//! One sample per retention pass, including the indexer and transient search
//! workers. A manually started daemon may share its cgroup with unrelated
//! processes, so only report the installed service's own accounting.

use std::fs;
use std::path::Path;
use std::time::Instant;
use ttx_api::v1::ServiceUsage;

fn counter(contents: &str, key: &str) -> Option<u64> {
    contents.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.parse().ok()).flatten()
    })
}

#[derive(Default)]
pub(super) struct Sampler {
    cpu: Option<(Instant, u64)>,
}

impl Sampler {
    pub(super) fn sample(&mut self) -> Option<ServiceUsage> {
        let membership = fs::read_to_string("/proc/self/cgroup").ok()?;
        let service = membership.lines().find_map(|s| s.strip_prefix("0::/"))?;
        let path = Path::new(service);
        if path.file_name()? != "ttxd.service"
            || path
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return None;
        }
        self.read(&Path::new("/sys/fs/cgroup").join(path), Instant::now())
    }

    fn read(&mut self, dir: &Path, now: Instant) -> Option<ServiceUsage> {
        let read = |name: &str| fs::read_to_string(dir.join(name)).ok();
        let cpu_millicores = read("cpu.stat").and_then(|stat| {
            let cpu = counter(&stat, "usage_usec")?;
            let (then, previous) = self.cpu.replace((now, cpu))?;
            // One core uses 1,000 microseconds of CPU per wall millisecond.
            cpu.checked_sub(previous)?
                .checked_div(now.duration_since(then).as_millis().try_into().ok()?)
        });
        let stat = read("memory.stat")?;
        Some(ServiceUsage {
            cpu_millicores,
            memory_bytes: read("memory.current")?.trim().parse().ok()?,
            anon_bytes: counter(&stat, "anon")?,
            file_bytes: counter(&stat, "file")?,
            reclaimable_slab_bytes: counter(&stat, "slab_reclaimable")?,
            memory_high_bytes: read("memory.high").and_then(|s| s.trim().parse().ok()),
            high_events: read("memory.events").and_then(|s| counter(&s, "high")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn sample_counts_all_cores_and_handles_missing_limits_and_counter_resets() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut sampler = Sampler::default();
        let then = Instant::now();
        fs::write(dir.join("cpu.stat"), "usage_usec 900\n").unwrap();
        assert!(sampler.read(dir, then).is_none());
        fs::write(dir.join("cpu.stat"), "usage_usec 3000900\n").unwrap();
        fs::write(dir.join("memory.current"), "1000\n").unwrap();
        fs::write(
            dir.join("memory.stat"),
            "file_dirty 10\nanon 100\nfile 200\nslab_reclaimable 300\n",
        )
        .unwrap();
        fs::write(dir.join("memory.high"), "max\n").unwrap();
        fs::write(dir.join("memory.events"), "high 0\n").unwrap();
        let status = sampler.read(dir, then + Duration::from_secs(2)).unwrap();
        assert_eq!(status.cpu_millicores, Some(1500));
        assert_eq!(status.file_bytes, 200);
        assert_eq!(status.memory_high_bytes, None);
        assert_eq!(status.high_events, Some(0));
        fs::write(dir.join("cpu.stat"), "usage_usec 0\n").unwrap();
        let reset = sampler.read(dir, then + Duration::from_secs(3)).unwrap();
        assert_eq!(reset.cpu_millicores, None);
    }
}
