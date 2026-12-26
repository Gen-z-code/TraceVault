//! Background job tracking: progress events, cancellation, bounded concurrency.
//!
//! Long-running commands run on Tauri's async worker threads (never the UI
//! thread). Each registers a job here, which records it in `background_jobs`,
//! emits throttled `job-progress` events to the UI, exposes a cancellation
//! flag, and holds a concurrency permit so at most `max_parallel` heavy jobs run.

use crate::database::Workspace;
use crate::error::{AppError, AppResult};
use crate::util::{new_id, now_utc};
use rusqlite::params;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct JobProgress {
    pub job_id: String,
    pub job_type: String,
    pub status: String,
    pub progress: f64,
    pub message: String,
}

pub type Emitter = Arc<dyn Fn(&JobProgress) + Send + Sync>;

struct Slots {
    running: Mutex<usize>,
    cv: Condvar,
}

pub struct JobManager {
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    slots: Arc<Slots>,
    max_parallel: Mutex<usize>,
    emitter: Mutex<Option<Emitter>>,
}

impl Default for JobManager {
    fn default() -> Self {
        JobManager {
            cancels: Mutex::new(HashMap::new()),
            slots: Arc::new(Slots { running: Mutex::new(0), cv: Condvar::new() }),
            max_parallel: Mutex::new(2),
            emitter: Mutex::new(None),
        }
    }
}

pub struct JobHandle {
    pub id: String,
    pub job_type: String,
    pub cancel: Arc<AtomicBool>,
    ws: Option<Workspace>,
    emitter: Option<Emitter>,
    slots: Arc<Slots>,
    last_emit: Mutex<Instant>,
    finished: AtomicBool,
}

impl JobManager {
    pub fn set_emitter(&self, e: Emitter) {
        *self.emitter.lock().expect("lock") = Some(e);
    }

    pub fn set_max_parallel(&self, n: usize) {
        *self.max_parallel.lock().expect("lock") = n.clamp(1, 8);
        self.slots.cv.notify_all();
    }

    /// Register a job and block until a concurrency slot is free.
    pub fn start(&self, ws: Option<&Workspace>, job_type: &str, case_id: Option<&str>, params_json: serde_json::Value) -> AppResult<JobHandle> {
        let id = new_id("JOB");
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancels.lock().expect("lock").insert(id.clone(), cancel.clone());
        if let Some(ws) = ws {
            let conn = ws.conn()?;
            conn.execute(
                "INSERT INTO background_jobs (id, job_type, case_id, status, params_json, created_at) VALUES (?1, ?2, ?3, 'queued', ?4, ?5)",
                params![id, job_type, case_id, params_json.to_string(), now_utc()],
            )?;
        }
        let emitter = self.emitter.lock().expect("lock").clone();
        let h = JobHandle {
            id: id.clone(),
            job_type: job_type.into(),
            cancel: cancel.clone(),
            ws: ws.cloned(),
            emitter,
            slots: self.slots.clone(),
            last_emit: Mutex::new(Instant::now() - Duration::from_secs(1)),
            finished: AtomicBool::new(false),
        };
        h.emit("queued", 0.0, "Waiting for a free worker slot");
        // Acquire a slot.
        let max = *self.max_parallel.lock().expect("lock");
        let mut running = self.slots.running.lock().expect("lock");
        while *running >= max {
            if cancel.load(Ordering::Relaxed) {
                drop(running);
                h.finish_cancelled_unslotted();
                return Err(AppError::Cancelled);
            }
            running = self.slots.cv.wait_timeout(running, Duration::from_millis(250)).expect("lock").0;
        }
        *running += 1;
        drop(running);
        if let Some(ws) = &h.ws {
            if let Ok(conn) = ws.conn() {
                let _ = conn.execute("UPDATE background_jobs SET status = 'running', started_at = ?2 WHERE id = ?1", params![h.id, now_utc()]);
            }
        }
        h.emit("running", 0.0, "Started");
        Ok(h)
    }

    pub fn cancel(&self, id: &str) -> bool {
        match self.cancels.lock().expect("lock").get(id) {
            Some(f) => {
                f.store(true, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    pub fn cancel_all(&self) {
        for f in self.cancels.lock().expect("lock").values() {
            f.store(true, Ordering::Relaxed);
        }
    }

    pub fn forget(&self, id: &str) {
        self.cancels.lock().expect("lock").remove(id);
    }

    pub fn running_count(&self) -> usize {
        *self.slots.running.lock().expect("lock")
    }
}

impl JobHandle {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn check(&self) -> AppResult<()> {
        if self.cancelled() {
            Err(AppError::Cancelled)
        } else {
            Ok(())
        }
    }

    fn emit(&self, status: &str, progress: f64, message: &str) {
        if let Some(e) = &self.emitter {
            e(&JobProgress { job_id: self.id.clone(), job_type: self.job_type.clone(), status: status.into(), progress, message: message.into() });
        }
    }

    /// Report progress (0..=1). Throttled to ~10 events per second.
    pub fn progress(&self, fraction: f64, message: &str) {
        let mut last = self.last_emit.lock().expect("lock");
        if last.elapsed() < Duration::from_millis(100) && fraction < 1.0 {
            return;
        }
        *last = Instant::now();
        drop(last);
        let f = fraction.clamp(0.0, 1.0);
        self.emit("running", f, message);
        if let Some(ws) = &self.ws {
            if let Ok(conn) = ws.conn() {
                let _ = conn.execute("UPDATE background_jobs SET progress = ?2, message = ?3 WHERE id = ?1", params![self.id, f, message]);
            }
        }
    }

    fn release(&self) {
        let mut r = self.slots.running.lock().expect("lock");
        *r = r.saturating_sub(1);
        self.slots.cv.notify_all();
    }

    fn finish_cancelled_unslotted(&self) {
        self.finished.store(true, Ordering::Relaxed);
        self.record("cancelled", "", serde_json::json!({}));
        self.emit("cancelled", 0.0, "Cancelled");
    }

    fn record(&self, status: &str, error: &str, result: serde_json::Value) {
        if let Some(ws) = &self.ws {
            if let Ok(conn) = ws.conn() {
                let _ = conn.execute(
                    "UPDATE background_jobs SET status = ?2, error = ?3, result_json = ?4, finished_at = ?5, progress = CASE WHEN ?2 = 'completed' THEN 1 ELSE progress END WHERE id = ?1",
                    params![self.id, status, error, result.to_string(), now_utc()],
                );
            }
        }
    }

    /// Complete the job with the outcome of its work.
    pub fn finish<T: Serialize>(self, result: &AppResult<T>, mgr: &JobManager) {
        self.finished.store(true, Ordering::Relaxed);
        match result {
            Ok(v) => {
                let summary = serde_json::to_value(v).ok().map(summarize).unwrap_or_default();
                self.record("completed", "", summary);
                self.emit("completed", 1.0, "Completed");
            }
            Err(AppError::Cancelled) => {
                self.record("cancelled", "", serde_json::json!({}));
                self.emit("cancelled", 0.0, "Cancelled");
            }
            Err(e) => {
                self.record("failed", &e.to_string(), serde_json::json!({}));
                self.emit("failed", 0.0, &e.to_string());
            }
        }
        self.release();
        mgr.forget(&self.id);
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        // A handle dropped without finish() (e.g. a panic) must still free its slot.
        if !self.finished.load(Ordering::Relaxed) {
            self.record("failed", "job ended unexpectedly", serde_json::json!({}));
            self.emit("failed", 0.0, "Job ended unexpectedly");
            self.release();
        }
    }
}

/// Keep stored job results small.
fn summarize(v: serde_json::Value) -> serde_json::Value {
    let s = v.to_string();
    if s.len() <= 4096 {
        v
    } else {
        serde_json::json!({ "note": "result too large to store; see the module view", "bytes": s.len() })
    }
}

#[derive(Debug, Serialize)]
pub struct JobRecord {
    pub id: String,
    pub job_type: String,
    pub case_id: Option<String>,
    pub status: String,
    pub progress: f64,
    pub message: String,
    pub error: String,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

pub fn list(conn: &rusqlite::Connection, limit: u32) -> AppResult<Vec<JobRecord>> {
    let mut st = conn.prepare("SELECT id, job_type, case_id, status, progress, message, error, created_at, started_at, finished_at FROM background_jobs ORDER BY created_at DESC LIMIT ?1")?;
    let rows = st.query_map([limit.min(500)], |r| {
        Ok(JobRecord { id: r.get(0)?, job_type: r.get(1)?, case_id: r.get(2)?, status: r.get(3)?, progress: r.get(4)?, message: r.get(5)?, error: r.get(6)?, created_at: r.get(7)?, started_at: r.get(8)?, finished_at: r.get(9)? })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// On open: jobs left `queued`/`running` by a crash are marked failed (transaction recovery).
pub fn recover_interrupted(conn: &rusqlite::Connection) -> AppResult<usize> {
    Ok(conn.execute(
        "UPDATE background_jobs SET status = 'failed', error = 'interrupted (application closed or crashed)', finished_at = ?1 WHERE status IN ('queued','running')",
        [now_utc()],
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_lifecycle_and_concurrency_limit() {
        let mgr = JobManager::default();
        mgr.set_max_parallel(1);
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev2 = events.clone();
        mgr.set_emitter(Arc::new(move |p: &JobProgress| ev2.lock().unwrap().push(p.status.clone())));
        let h = mgr.start(None, "test", None, serde_json::json!({})).unwrap();
        assert_eq!(mgr.running_count(), 1);
        // A second job must wait; cancel it while queued.
        let mgr = Arc::new(mgr);
        let m2 = mgr.clone();
        let t = std::thread::spawn(move || m2.start(None, "test2", None, serde_json::json!({})).map(|h| h.id.clone()));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(mgr.running_count(), 1);
        mgr.cancel_all();
        assert!(matches!(t.join().unwrap(), Err(AppError::Cancelled)));
        h.finish::<()>(&Ok(()), &mgr);
        assert_eq!(mgr.running_count(), 0);
        let evs = events.lock().unwrap();
        assert!(evs.contains(&"completed".to_string()));
        assert!(evs.contains(&"cancelled".to_string()));
    }

    #[test]
    fn dropped_handle_releases_slot() {
        let mgr = JobManager::default();
        {
            let _h = mgr.start(None, "x", None, serde_json::json!({})).unwrap();
            assert_eq!(mgr.running_count(), 1);
        }
        assert_eq!(mgr.running_count(), 0);
    }
}
