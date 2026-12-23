//! The media keys, a supervisor service. The compositor writes a line per key down its wire
//! (fd `compositor`: `volume up`, `volume down`, `volume mute`, `mic mute`, `brightness up`,
//! `brightness down`, `backlight off`, `backlight dim`, `backlight restore`) and this does the
//! part neither it nor any app may: the default sink and source through PipeWire (group pipewire,
//! `/run/pipewire`) and the backlight through sysfs (group video; the supervisor leaves this
//! member its `/sys` writable). Nothing else comes down the wire and nothing goes back up.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::{Duration, Instant};

use clap::Parser;
use drv_os::fds::Kind;

#[derive(Parser)]
struct Args {
    /// wpctl, for the volume. Without it the volume keys do nothing.
    #[arg(long)]
    wpctl: Option<PathBuf>,
    /// Volume step, in percent.
    #[arg(long, default_value_t = 5)]
    volume_step: u32,
    /// Brightness step, in percent of the perceived level (see `brightness_step`).
    #[arg(long, default_value_t = 5)]
    brightness_step: u64,
    /// The backlight never goes below this raw value: dark, not off.
    #[arg(long, default_value_t = 2)]
    brightness_floor: u64,
}

const BACKLIGHT: &str = "/sys/class/backlight";

fn main() {
    let args = Args::parse();
    let mut fds = match drv_os::fds::take() {
        Ok(fds) => fds,
        Err(err) => {
            drv_os::say!("drv-keys: the supervisor's fds: {err}");
            process::exit(1);
        }
    };
    let compositor = match fds.socket("compositor", Kind::Stream) {
        Ok(fd) => UnixStream::from(fd),
        Err(err) => {
            drv_os::say!("drv-keys: fd \"compositor\" from the supervisor: {err}");
            process::exit(1);
        }
    };
    let mut last: Last = None;
    let mut sink_mute: LastMute = None;
    let mut source_mute: LastMute = None;
    let mut backlight = BacklightState::default();
    let backlight_dir = Path::new(BACKLIGHT);
    for line in BufReader::new(compositor).lines() {
        let line = match line {
            Ok(line) => line,
            Err(err) => {
                drv_os::say!("drv-keys: the compositor's line: {err}");
                process::exit(1);
            }
        };
        let result = match line.as_str() {
            "volume up" => step_volume(&args, &mut last, 1.0),
            "volume down" => step_volume(&args, &mut last, -1.0),
            "volume mute" => toggle_mute(&args, &mut sink_mute, "@DEFAULT_AUDIO_SINK@"),
            "mic mute" => toggle_mute(&args, &mut source_mute, "@DEFAULT_AUDIO_SOURCE@"),
            "brightness up" => brightness_in(backlight_dir, &args, &mut backlight, 1).map(|()| None),
            "brightness down" => brightness_in(backlight_dir, &args, &mut backlight, -1).map(|()| None),
            "backlight off" => backlight.off(backlight_dir),
            "backlight dim" => backlight.dim(backlight_dir),
            "backlight restore" => backlight.restore(backlight_dir),
            other => Err(format!("not a key: {other:?}")),
        };
        match result {
            Ok(Some(change)) => drv_os::say!("drv-keys: {line}: {change}"),
            Ok(None) => drv_os::say!("drv-keys: {line}"),
            Err(err) => drv_os::say!("drv-keys: {line}: {err}"),
        }
    }
    // The compositor closed its end: the set is going down.
}

/// The burst a volume step belongs to: presses this close together step from the volume the
/// last one set, not from what the sink reports. A Bluetooth sink with absolute volume answers
/// late (AVRCP) and rounded to its own levels, so reading it back mid-burst moves the volume
/// back, or not at all.
const BURST: Duration = Duration::from_millis(1500);

/// The volume the last step set, and when.
type Last = Option<(Instant, f64)>;

/// The mute state the last mute press set, and when.
type LastMute = Option<(Instant, bool)>;

/// Mute or unmute `target` (the default sink or source), the opposite of what it is now. Like
/// the volume, a burst of presses toggles from the state the last press set: a Bluetooth sink
/// reports its mute late, and `wpctl set-mute toggle` flips what it reports, so two quick
/// presses could both mute (and the second never unmute). Sets the state explicitly.
fn toggle_mute(args: &Args, last: &mut LastMute, target: &str) -> Result<Option<String>, String> {
    let (_, reported) = get_volume_of(args, target)?;
    let base = match *last {
        Some((at, set)) if at.elapsed() < BURST => set,
        _ => reported,
    };
    let want = !base;
    volume(args, &["set-mute", target, if want { "1" } else { "0" }], None)?;
    *last = Some((Instant::now(), want));
    Ok(Some(format!(
        "{} -> {} (it said {})",
        mute_word(base),
        mute_word(want),
        mute_word(reported)
    )))
}

fn mute_word(muted: bool) -> &'static str {
    if muted { "muted" } else { "unmuted" }
}

/// One step up or down of the default sink, as an absolute volume (wpctl's cubic scale, like
/// `get-volume`), up to 1.0. Says what it started from, what it set and what the sink says.
fn step_volume(args: &Args, last: &mut Last, direction: f64) -> Result<Option<String>, String> {
    let (reported, _) = get_volume_of(args, "@DEFAULT_AUDIO_SINK@")?;
    let base = match *last {
        Some((at, set)) if at.elapsed() < BURST => set,
        _ => reported,
    };
    let want = (base + direction * args.volume_step as f64 / 100.0).clamp(0.0, 1.0);
    let want = (want * 100.0).round() / 100.0;
    volume(args, &["set-volume", "@DEFAULT_AUDIO_SINK@"], Some(format!("{want:.2}")))?;
    *last = Some((Instant::now(), want));
    Ok(Some(format!("{base:.2} -> {want:.2} (the sink said {reported:.2})")))
}

/// The volume of `target` and whether it is muted (`wpctl get-volume`: `Volume: 0.45`, then
/// `[MUTED]` when muted).
fn get_volume_of(args: &Args, target: &str) -> Result<(f64, bool), String> {
    let wpctl = args.wpctl.as_ref().ok_or("no wpctl")?;
    let out = Command::new(wpctl)
        .args(["get-volume", target])
        .output()
        .map_err(|e| format!("{}: {e}", wpctl.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!("wpctl get-volume: {}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
    }
    parse_get_volume(&text).ok_or_else(|| format!("wpctl get-volume: {:?}", text.trim()))
}

fn parse_get_volume(text: &str) -> Option<(f64, bool)> {
    let mut words = text.split_whitespace();
    if words.next()? != "Volume:" {
        return None;
    }
    let volume = words.next()?.parse().ok()?;
    let muted = words.any(|w| w == "[MUTED]");
    Some((volume, muted))
}

fn volume(args: &Args, wpctl_args: &[&str], step: Option<String>) -> Result<(), String> {
    let wpctl = args.wpctl.as_ref().ok_or("no wpctl")?;
    let mut cmd = Command::new(wpctl);
    cmd.args(wpctl_args);
    if let Some(step) = step {
        cmd.arg(step);
    }
    let out = cmd.output().map_err(|e| format!("{}: {e}", wpctl.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "wpctl: {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Saved raw brightness for a panel before `backlight dim` or `backlight off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SavedBacklight {
    /// Original raw brightness to restore.
    original: u64,
    /// The reduced raw brightness written (`0` for off, dimmed value for dim).
    applied: u64,
}

/// Tracks saved pre-dim/pre-off brightness per sysfs backlight panel.
#[derive(Debug, Default)]
struct BacklightState {
    saved: HashMap<PathBuf, SavedBacklight>,
}

impl BacklightState {
    /// Saves the current raw brightness (if not already saved or already off) and writes `0`.
    fn off(&mut self, backlight_dir: &Path) -> Result<Option<String>, String> {
        let panels = list_panels(backlight_dir)?;
        if panels.is_empty() {
            return Ok(None);
        }
        let mut changes = Vec::new();
        for panel in panels {
            let cur = read_number(&panel.join("brightness"))?;
            if let Some(entry) = self.saved.get_mut(&panel) {
                entry.applied = 0;
            } else if cur > 0 {
                self.saved.insert(
                    panel.clone(),
                    SavedBacklight {
                        original: cur,
                        applied: 0,
                    },
                );
            }
            if cur != 0 {
                std::fs::write(panel.join("brightness"), "0")
                    .map_err(|e| format!("{}: {e}", panel.display()))?;
                changes.push(format!("{cur} -> 0"));
            }
        }
        Ok((!changes.is_empty()).then(|| changes.join(", ")))
    }

    /// Saves the current raw brightness (if not already saved) and writes `(cur / 5).max(2)`
    /// when that is strictly less than the current value.
    fn dim(&mut self, backlight_dir: &Path) -> Result<Option<String>, String> {
        let panels = list_panels(backlight_dir)?;
        if panels.is_empty() {
            return Ok(None);
        }
        let mut changes = Vec::new();
        for panel in panels {
            if self.saved.contains_key(&panel) {
                continue;
            }
            let cur = read_number(&panel.join("brightness"))?;
            let target = (cur / 5).max(2);
            if target < cur {
                self.saved.insert(
                    panel.clone(),
                    SavedBacklight {
                        original: cur,
                        applied: target,
                    },
                );
                std::fs::write(panel.join("brightness"), target.to_string())
                    .map_err(|e| format!("{}: {e}", panel.display()))?;
                changes.push(format!("{cur} -> {target}"));
            }
        }
        Ok((!changes.is_empty()).then(|| changes.join(", ")))
    }

    /// Restores the saved raw brightness if one exists and the panel is still off or dimmed,
    /// clearing the saved state either way.
    fn restore(&mut self, backlight_dir: &Path) -> Result<Option<String>, String> {
        let panels = list_panels(backlight_dir)?;
        if panels.is_empty() {
            self.saved.clear();
            return Ok(None);
        }
        let mut changes = Vec::new();
        for panel in panels {
            let Some(saved) = self.saved.remove(&panel) else {
                continue;
            };
            let cur = read_number(&panel.join("brightness"))?;
            let max = read_number(&panel.join("max_brightness"))?;
            if cur == 0 || cur <= saved.applied {
                let target = saved.original.min(max);
                if cur != target {
                    std::fs::write(panel.join("brightness"), target.to_string())
                        .map_err(|e| format!("{}: {e}", panel.display()))?;
                    changes.push(format!("{cur} -> {target}"));
                }
            }
        }
        Ok((!changes.is_empty()).then(|| changes.join(", ")))
    }

    fn clear_panel(&mut self, panel: &Path) {
        self.saved.remove(panel);
    }
}

fn list_panels(backlight_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match std::fs::read_dir(backlight_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("{}: {err}", backlight_dir.display())),
    };
    let mut panels = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("{}: {e}", backlight_dir.display()))?
            .path();
        panels.push(path);
    }
    panels.sort();
    Ok(panels)
}

/// Every panel under `backlight_dir`, one step up or down, clamped to the floor.
/// Clears any saved dim/off state so manual control wins cleanly.
fn brightness_in(
    backlight_dir: &Path,
    args: &Args,
    state: &mut BacklightState,
    direction: i64,
) -> Result<(), String> {
    let panels = list_panels(backlight_dir)?;
    if panels.is_empty() {
        return Err("no backlight".to_owned());
    }
    for panel in panels {
        state.clear_panel(&panel);
        let max = read_number(&panel.join("max_brightness"))?;
        let now = read_number(&panel.join("brightness"))?;
        let want = brightness_step(now, max, args.brightness_step, args.brightness_floor, direction);
        std::fs::write(panel.join("brightness"), want.to_string())
            .map_err(|e| format!("{}: {e}", panel.display()))?;
    }
    Ok(())
}

/// Brightness is perceived roughly as a power of the panel's value (brightnessctl's `-e`):
/// the step is in percent of `(now / max) ^ (1 / 4)`, so the dark end gets small steps and
/// the bright end large ones. Each press moves at least one raw unit, never below the floor.
const EXPONENT: f64 = 4.0;

fn brightness_step(now: u64, max: u64, step: u64, floor: u64, direction: i64) -> u64 {
    if max == 0 {
        return 0;
    }
    let floor = floor.min(max);
    let level = (now.min(max) as f64 / max as f64).powf(1.0 / EXPONENT);
    let level = (level + direction.signum() as f64 * step as f64 / 100.0).clamp(0.0, 1.0);
    let mut want = (level.powf(EXPONENT) * max as f64).round() as u64;
    if direction > 0 && want <= now {
        want = now + 1;
    } else if direction < 0 && want >= now {
        want = now.saturating_sub(1);
    }
    want.clamp(floor, max)
}

#[cfg(test)]
mod tests {
    use super::{Args, BacklightState, brightness_in, brightness_step, parse_get_volume, read_number};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct FakeBacklight {
        root: PathBuf,
        panel: PathBuf,
    }

    impl FakeBacklight {
        fn new(initial: u64, max: u64) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "drv-keys-test-{}-{id}",
                std::process::id()
            ));
            let panel = root.join("apple-panel-bl");
            std::fs::create_dir_all(&panel).unwrap();
            std::fs::write(panel.join("max_brightness"), max.to_string()).unwrap();
            std::fs::write(panel.join("brightness"), initial.to_string()).unwrap();
            Self { root, panel }
        }

        fn read(&self) -> u64 {
            read_number(&self.panel.join("brightness")).unwrap()
        }

        fn write(&self, val: u64) {
            std::fs::write(self.panel.join("brightness"), val.to_string()).unwrap();
        }
    }

    impl Drop for FakeBacklight {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn test_args() -> Args {
        Args {
            wpctl: None,
            volume_step: 5,
            brightness_step: 5,
            brightness_floor: 2,
        }
    }

    #[test]
    fn reads_volume_and_mute() {
        assert_eq!(parse_get_volume("Volume: 0.45\n"), Some((0.45, false)));
        assert_eq!(parse_get_volume("Volume: 0.60 [MUTED]\n"), Some((0.6, true)));
        assert_eq!(parse_get_volume("Volume: 1.00 [MUTED]"), Some((1.0, true)));
        assert_eq!(parse_get_volume("nothing"), None);
        assert_eq!(parse_get_volume(""), None);
    }

    #[test]
    fn steps_are_exponential() {
        // max 500 (the M2 Air's panel): 5% of the perceived level from full is 500*0.95^4.
        assert_eq!(brightness_step(500, 500, 5, 2, -1), 407);
        // From the dark end the step is small, but at least one unit.
        assert_eq!(brightness_step(2, 500, 5, 2, 1), 4);
        assert_eq!(brightness_step(3, 500, 5, 2, -1), 2);
        // Never below the floor, never above max.
        assert_eq!(brightness_step(2, 500, 5, 2, -1), 2);
        assert_eq!(brightness_step(499, 500, 5, 2, 1), 500);
        // Up then down comes back to where it started (away from the floor).
        let up = brightness_step(100, 500, 5, 2, 1);
        assert_eq!(brightness_step(up, 500, 5, 2, -1), 100);
    }

    #[test]
    fn backlight_off_and_restore() {
        let bl = FakeBacklight::new(250, 500);
        let mut state = BacklightState::default();

        assert_eq!(state.off(&bl.root).unwrap(), Some("250 -> 0".to_owned()));
        assert_eq!(bl.read(), 0);

        // Repeated off keeps original saved value and is a no-op on sysfs.
        assert_eq!(state.off(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 0);

        // Restore brings back 250 and clears saved state.
        assert_eq!(state.restore(&bl.root).unwrap(), Some("0 -> 250".to_owned()));
        assert_eq!(bl.read(), 250);

        // Second restore is a no-op.
        assert_eq!(state.restore(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 250);
    }

    #[test]
    fn backlight_off_when_already_zero_does_not_save_zero() {
        let bl = FakeBacklight::new(0, 500);
        let mut state = BacklightState::default();

        assert_eq!(state.off(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 0);
        assert_eq!(state.restore(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 0);
    }

    #[test]
    fn backlight_dim_off_restore_preserves_original() {
        let bl = FakeBacklight::new(250, 500);
        let mut state = BacklightState::default();

        // Dim writes (250 / 5).max(2) = 50.
        assert_eq!(state.dim(&bl.root).unwrap(), Some("250 -> 50".to_owned()));
        assert_eq!(bl.read(), 50);

        // Repeated dim does not double-dim or overwrite original.
        assert_eq!(state.dim(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 50);

        // Transitioning dim -> off preserves original 250.
        assert_eq!(state.off(&bl.root).unwrap(), Some("50 -> 0".to_owned()));
        assert_eq!(bl.read(), 0);

        // Dim while off does nothing and does not overwrite original.
        assert_eq!(state.dim(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 0);

        // Restore brings back the original 250, not 50.
        assert_eq!(state.restore(&bl.root).unwrap(), Some("0 -> 250".to_owned()));
        assert_eq!(bl.read(), 250);
    }

    #[test]
    fn backlight_dim_respects_floor_and_only_dims_downward() {
        let bl = FakeBacklight::new(2, 500);
        let mut state = BacklightState::default();

        // (2 / 5).max(2) == 2, not < 2, so nothing is written or saved.
        assert_eq!(state.dim(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 2);
        assert!(state.saved.is_empty());

        // Value 5 dims to (5 / 5).max(2) = 2.
        bl.write(5);
        assert_eq!(state.dim(&bl.root).unwrap(), Some("5 -> 2".to_owned()));
        assert_eq!(bl.read(), 2);
        assert_eq!(state.restore(&bl.root).unwrap(), Some("2 -> 5".to_owned()));
        assert_eq!(bl.read(), 5);
    }

    #[test]
    fn manual_brightness_clears_saved_state() {
        let bl = FakeBacklight::new(250, 500);
        let args = test_args();
        let mut state = BacklightState::default();

        assert_eq!(state.dim(&bl.root).unwrap(), Some("250 -> 50".to_owned()));
        assert_eq!(bl.read(), 50);

        // Manual brightness up steps from 50 and clears saved dim state.
        brightness_in(&bl.root, &args, &mut state, 1).unwrap();
        let after_up = bl.read();
        assert!(after_up > 50);
        assert!(state.saved.is_empty());

        // Subsequent restore does NOT overwrite the user's manual level.
        assert_eq!(state.restore(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), after_up);

        // Same for manual brightness down after off.
        assert_eq!(state.off(&bl.root).unwrap(), Some(format!("{after_up} -> 0")));
        brightness_in(&bl.root, &args, &mut state, -1).unwrap();
        assert_eq!(bl.read(), 2);
        assert!(state.saved.is_empty());
        assert_eq!(state.restore(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 2);
    }

    #[test]
    fn restore_does_not_clobber_external_increase() {
        let bl = FakeBacklight::new(250, 500);
        let mut state = BacklightState::default();

        assert_eq!(state.dim(&bl.root).unwrap(), Some("250 -> 50".to_owned()));
        // External writer raised brightness above the dimmed level.
        bl.write(180);
        assert_eq!(state.restore(&bl.root).unwrap(), None);
        assert_eq!(bl.read(), 180);
        assert!(state.saved.is_empty());
    }
}

fn read_number(path: &Path) -> Result<u64, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.trim()
        .parse()
        .map_err(|e| format!("{}: {text:?}: {e}", path.display()))
}
