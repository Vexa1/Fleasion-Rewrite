//! Audio preview backend for the Scraper tab.
//!
//! Rodio owns the default output device on macOS. The stream is kept alive for
//! the whole preview so pause/stop and repeated playback work; decoding happens
//! in memory from the cached asset bytes. Other platforms build without rodio
//! (no system audio development libraries are needed for tests) and the
//! Scraper shows that audio playback is a macOS feature.

#[cfg(target_os = "macos")]
mod macos {
    use std::io::Cursor;

    /// A lazily opened audio output plus its current sink.
    pub struct AudioPreview {
        _stream: rodio::OutputStream,
        sink: rodio::Sink,
    }

    impl AudioPreview {
        /// Open the default output device.
        pub fn new() -> Result<Self, String> {
            let stream = rodio::OutputStreamBuilder::open_default_stream()
                .map_err(|error| format!("No audio output device: {error}"))?;
            let sink = rodio::Sink::connect_new(stream.mixer());
            Ok(Self {
                _stream: stream,
                sink,
            })
        }

        /// Replace the current sound with these bytes and start playing.
        pub fn play_bytes(&mut self, bytes: Vec<u8>) -> Result<(), String> {
            self.sink.stop();
            let decoder = rodio::Decoder::try_from(Cursor::new(bytes))
                .map_err(|error| format!("Unsupported audio: {error}"))?;
            self.sink.append(decoder);
            self.sink.play();
            Ok(())
        }

        /// Pause or resume.
        pub fn toggle_pause(&mut self) {
            if self.sink.is_paused() {
                self.sink.play();
            } else {
                self.sink.pause();
            }
        }

        /// Stop and drop the queued sound.
        pub fn stop(&mut self) {
            self.sink.stop();
        }

        /// Whether a sound is queued and not paused.
        #[must_use]
        pub fn is_playing(&self) -> bool {
            !self.sink.empty() && !self.sink.is_paused()
        }

        /// Whether a sound is queued but paused.
        #[must_use]
        pub fn is_paused(&self) -> bool {
            self.sink.is_paused() && !self.sink.empty()
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::AudioPreview;

/// Whether this build can play cached audio.
#[must_use]
pub const fn audio_supported() -> bool {
    cfg!(target_os = "macos")
}
