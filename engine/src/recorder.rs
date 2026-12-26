//! Call recordings and transcripts. Everything here stays on this computer: the audio is
//! written to the node's data folder and whisper.cpp (built into the app) turns it into
//! text on this machine. Nothing is uploaded, not to the relay, not to Veyns, not to anyone.
//!
//! The page sends 16 kHz, 16-bit stereo PCM: the left channel is this person's microphone,
//! the right channel is the other person. That split labels who said what.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const RATE: u32 = 16000;
const CHANNELS: u16 = 2;
pub const BYTES_PER_SECOND: u64 = RATE as u64 * CHANNELS as u64 * 2;
pub const MAX_SECONDS: u64 = 3 * 3600;
const MODELS: [&str; 5] = ["ggml-base.bin", "ggml-base-q5_1.bin", "ggml-small.bin", "ggml-base.en.bin", "ggml-tiny.bin"];
const VAD_MODEL: &str = "ggml-silero-v5.1.2.bin";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Recording {
    pub id: String,
    pub call_id: String,
    pub me: Option<String>,
    pub peer: Option<String>,
    /// Milliseconds since 1970, as the old engine stored it.
    pub started_at: i64,
    pub seconds: u64,
    pub status: String,
    #[serde(default)]
    pub transcribe: bool,
    pub language: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Whisper {
    pub model: Option<PathBuf>,
    pub vad: Option<PathBuf>,
}

impl Whisper {
    pub fn ready(&self) -> bool {
        cfg!(feature = "whisper") && self.model.is_some()
    }
}

/// Finds a speech model (and the voice detection model) in the given folders.
pub fn find_whisper(roots: &[PathBuf]) -> Whisper {
    let mut w = Whisper::default();
    for root in roots {
        for name in MODELS {
            if w.model.is_none() && root.join(name).is_file() {
                w.model = Some(root.join(name));
            }
        }
        // Voice detection: only stretches where someone speaks are transcribed. Without it
        // Whisper tends to invent sentences during silence and background noise.
        if w.vad.is_none() && root.join(VAD_MODEL).is_file() {
            w.vad = Some(root.join(VAD_MODEL));
        }
    }
    w
}

fn wav_header(data_bytes: u64) -> [u8; 44] {
    let mut h = [0u8; 44];
    let d = data_bytes as u32;
    h[0..4].copy_from_slice(b"RIFF");
    h[4..8].copy_from_slice(&(36 + d).to_le_bytes());
    h[8..12].copy_from_slice(b"WAVE");
    h[12..16].copy_from_slice(b"fmt ");
    h[16..20].copy_from_slice(&16u32.to_le_bytes());
    h[20..22].copy_from_slice(&1u16.to_le_bytes());
    h[22..24].copy_from_slice(&CHANNELS.to_le_bytes());
    h[24..28].copy_from_slice(&RATE.to_le_bytes());
    h[28..32].copy_from_slice(&(BYTES_PER_SECOND as u32).to_le_bytes());
    h[32..34].copy_from_slice(&(CHANNELS * 2).to_le_bytes());
    h[34..36].copy_from_slice(&16u16.to_le_bytes());
    h[36..40].copy_from_slice(b"data");
    h[40..44].copy_from_slice(&d.to_le_bytes());
    h
}

struct Open {
    id: String,
    file: File,
    bytes: u64,
    carry: Vec<u8>,
}

pub struct Recorder {
    pub root: PathBuf,
    open: Option<Open>,
    pub queue: Vec<String>,
    pub busy: bool,
}

impl Recorder {
    /// Opens the recordings folder and repairs anything a crash left behind.
    pub fn new(data_dir: &Path, list: &mut [Recording]) -> Result<Self> {
        let root = std::path::absolute(data_dir.join("recordings"))?;
        fs::create_dir_all(&root)?;
        let mut r = Recorder { root, open: None, queue: vec![], busy: false };
        for entry in list.iter_mut() {
            if entry.status == "recording" {
                // A crash mid call leaves a header that says zero bytes: repair it from the file size.
                let file = r.dir_of(&entry.id).join("audio.wav");
                if let Ok(meta) = fs::metadata(&file) {
                    let bytes = meta.len().saturating_sub(44);
                    let whole = bytes - bytes % 4;
                    if let Ok(mut f) = OpenOptions::new().write(true).open(&file) {
                        let _ = f.write_all(&wav_header(whole));
                    }
                    entry.seconds = (bytes as f64 / BYTES_PER_SECOND as f64).round() as u64;
                    entry.status = if entry.transcribe { "queued".into() } else { "saved".into() };
                    if entry.transcribe {
                        r.queue.push(entry.id.clone());
                    }
                } else {
                    entry.status = "failed".into();
                    entry.error = Some("The recording file is missing.".into());
                }
            }
            if (entry.status == "transcribing" || entry.status == "queued") && entry.transcribe {
                entry.status = "queued".into();
                if !r.queue.contains(&entry.id) {
                    r.queue.push(entry.id.clone());
                }
            }
        }
        Ok(r)
    }

    pub fn dir_of(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    pub fn active(&self) -> Option<&str> {
        self.open.as_ref().map(|o| o.id.as_str())
    }

    /// `transcribe`: true only when both people agreed to a transcript, not just to the recording.
    pub fn start(&mut self, list: &mut Vec<Recording>, call_id: &str, me: Option<String>, peer: Option<String>, transcribe: bool) -> Result<String> {
        if let Some(o) = &self.open {
            return Ok(o.id.clone());
        }
        let now = chrono::Utc::now();
        let id = format!("{}-{}", now.format("%Y%m%d-%H%M%S"), call_id.chars().take(6).collect::<String>());
        fs::create_dir_all(self.dir_of(&id))?;
        let mut file = File::create(self.dir_of(&id).join("audio.wav"))?;
        file.write_all(&wav_header(0))?;
        list.insert(0, Recording {
            id: id.clone(), call_id: call_id.into(), me, peer, started_at: now.timestamp_millis(), seconds: 0,
            status: "recording".into(), transcribe, language: None, error: None,
        });
        self.open = Some(Open { id: id.clone(), file, bytes: 0, carry: vec![] });
        Ok(id)
    }

    /// Appends PCM from the page. Partial frames are carried over so channels never swap.
    pub fn write(&mut self, list: &mut [Recording], chunk: &[u8]) -> bool {
        let Some(o) = self.open.as_mut() else { return false };
        if chunk.is_empty() || o.bytes >= MAX_SECONDS * BYTES_PER_SECOND {
            return false;
        }
        let mut buf = std::mem::take(&mut o.carry);
        buf.extend_from_slice(chunk);
        let whole = buf.len() - buf.len() % 4;
        o.carry = buf[whole..].to_vec();
        if whole > 0 {
            if o.file.write_all(&buf[..whole]).is_err() {
                return false;
            }
            o.bytes += whole as u64;
            if let Some(e) = list.iter_mut().find(|r| r.id == o.id) {
                e.seconds = (o.bytes as f64 / BYTES_PER_SECOND as f64).round() as u64;
            }
        }
        true
    }

    /// Closes the file. Returns true when a transcript job was queued.
    pub fn stop(&mut self, list: &mut [Recording]) -> bool {
        let Some(mut o) = self.open.take() else { return false };
        let _ = o.file.seek(SeekFrom::Start(0)).and_then(|_| o.file.write_all(&wav_header(o.bytes)));
        drop(o.file);
        let Some(entry) = list.iter_mut().find(|r| r.id == o.id) else { return false };
        entry.seconds = (o.bytes as f64 / BYTES_PER_SECOND as f64).round() as u64;
        if o.bytes < BYTES_PER_SECOND {
            entry.status = "empty".into();
        } else if !entry.transcribe {
            entry.status = "saved".into();
        } else {
            entry.status = "queued".into();
            self.queue.push(entry.id.clone());
            return true;
        }
        false
    }

    pub fn file(&self, list: &[Recording], id: &str, name: &str) -> Option<PathBuf> {
        let entry = list.iter().find(|r| r.id == id)?;
        (name == "audio.wav" || (name == "transcript.txt" && entry.transcribe)).then(|| self.dir_of(id).join(name))
    }

    pub fn folder(&self, list: &[Recording], id: &str) -> PathBuf {
        if list.iter().any(|r| r.id == id) { self.dir_of(id) } else { self.root.clone() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Line {
    pub at: i64,
    pub who: String,
    pub text: String,
}

fn clock(ms: i64) -> String {
    let s = ms / 1000;
    format!("{:02}:{:02}", s / 60, s % 60)
}

/// Writes transcript.txt and transcript.json for a finished recording. Blocking: run off the async runtime.
pub fn transcribe_to_files(w: &Whisper, dir: &Path, entry: &Recording) -> Result<Option<String>> {
    let (language, lines) = transcribe(w, &dir.join("audio.wav"))?;
    let names = |who: &str| match who {
        "me" => entry.me.clone().unwrap_or("Me".into()),
        "them" => entry.peer.clone().unwrap_or("Them".into()),
        _ => "Both".into(),
    };
    let when = chrono::DateTime::from_timestamp_millis(entry.started_at)
        .map(|t| t.with_timezone(&chrono::Local).format("%-m/%-d/%Y, %-I:%M:%S %p").to_string())
        .unwrap_or_default();
    let eol = if cfg!(windows) { "\r\n" } else { "\n" };
    let mut text = vec![
        format!("Call with {} \u{b7} {when} \u{b7} {}", entry.peer.as_deref().unwrap_or("contact"), clock(entry.seconds as i64 * 1000)),
        "Transcribed on this computer with whisper.cpp. Not uploaded anywhere.".into(),
        String::new(),
    ];
    text.extend(lines.iter().map(|l| format!("[{}] {}: {}", clock(l.at), names(&l.who), l.text)));
    text.push(String::new());
    fs::write(dir.join("transcript.txt"), text.join(eol))?;
    fs::write(dir.join("transcript.json"), serde_json::to_string_pretty(&serde_json::json!({ "language": language, "lines": lines }))?)?;
    Ok(language)
}

#[cfg(feature = "whisper")]
fn transcribe(w: &Whisper, wav: &Path) -> Result<(Option<String>, Vec<Line>)> {
    use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters, WhisperVadParams};
    let model = w.model.as_ref().ok_or_else(|| anyhow!("no speech model"))?;
    let mut reader = hound::WavReader::open(wav)?;
    let spec = reader.spec();
    if spec.channels != 2 || spec.sample_rate != RATE || spec.bits_per_sample != 16 {
        return Err(anyhow!("unexpected audio format"));
    }
    let samples: Vec<i16> = reader.samples::<i16>().collect::<Result<_, _>>()?;
    let left: Vec<f32> = samples.iter().step_by(2).map(|s| *s as f32 / 32768.0).collect();
    let right: Vec<f32> = samples.iter().skip(1).step_by(2).map(|s| *s as f32 / 32768.0).collect();
    let mono: Vec<f32> = left.iter().zip(&right).map(|(l, r)| (l + r) / 2.0).collect();

    whisper_rs::install_logging_hooks();
    let ctx = WhisperContext::new_with_params(model.to_str().ok_or_else(|| anyhow!("model path"))?, WhisperContextParameters::default())
        .map_err(|e| anyhow!("could not load the speech model: {e}"))?;
    let mut state = ctx.create_state().map_err(|e| anyhow!("{e}"))?;
    let mut params = FullParams::new(SamplingStrategy::Greedy { best_of: 1 });
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).saturating_sub(1).clamp(1, 8);
    params.set_n_threads(threads as i32);
    params.set_language(Some("auto"));
    params.set_suppress_nst(true);
    params.set_print_progress(false);
    params.set_print_realtime(false);
    params.set_print_special(false);
    params.set_print_timestamps(false);
    let vad_path = w.vad.as_ref().and_then(|p| p.to_str().map(String::from));
    if let Some(vad) = &vad_path {
        params.set_vad_model_path(Some(vad));
        params.enable_vad(true);
        params.set_vad_params(WhisperVadParams::default());
    }
    state.full(params, &mono).map_err(|e| anyhow!("whisper failed: {e}"))?;
    let language = whisper_rs::get_lang_str(state.full_lang_id_from_state()).map(String::from);
    let mut lines = vec![];
    for i in 0..state.full_n_segments() {
        let Some(seg) = state.get_segment(i) else { continue };
        let (t0, t1) = (seg.start_timestamp(), seg.end_timestamp());
        let text = seg.to_str_lossy().map(|t| t.trim().to_string()).unwrap_or_default();
        let upper = text.to_uppercase();
        if text.is_empty() || ["[BLANK_AUDIO]", "[MUSIC]", "[SILENCE]"].contains(&upper.as_str()) {
            continue;
        }
        lines.push(Line { at: t0 * 10, who: speaker(&left, &right, t0, t1).into(), text });
    }
    Ok((language, lines))
}

#[cfg(not(feature = "whisper"))]
fn transcribe(_: &Whisper, _: &Path) -> Result<(Option<String>, Vec<Line>)> {
    Err(anyhow!("This build has no transcription engine."))
}

/// Who spoke in [t0, t1] (centiseconds): the louder channel, if clearly louder.
#[allow(dead_code)]
fn speaker(left: &[f32], right: &[f32], t0: i64, t1: i64) -> &'static str {
    let from = ((t0.max(0) as u64 * RATE as u64) / 100) as usize;
    let to = (((t1.max(0) as u64 * RATE as u64) / 100) as usize).min(left.len());
    if from >= to {
        return "both";
    }
    let e0: f64 = left[from..to].iter().map(|s| s.abs() as f64).sum();
    let e1: f64 = right[from..to].iter().map(|s| s.abs() as f64).sum();
    if e0 > 1.1 * e1 {
        "me"
    } else if e1 > 1.1 * e0 {
        "them"
    } else {
        "both"
    }
}
