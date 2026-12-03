use crate::models;
use crate::stats::Stats;
use crate::structs::{SeededData, TimePoint};

use chrono::FixedOffset;
use chrono::{DateTime, Timelike};
use crossbeam_channel::Sender;
use rand_core::{Rng, SeedableRng};
use rand_distr::Distribution;
use rand_distr::Poisson;
use rand_distr::Uniform;
use rand_pcg::Pcg32;
use serde::Deserialize;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WINDOW_WIDTH_IN_SECS: u64 = 10;

/// Stage 1: generate timestamps.
/// Generate a throughput according to some distribution and never stops. It always prepares the next windows (i.e., not
/// the one being sent)
pub trait Stage1:
    Iterator<Item = SeededData<TimePoint>> + Clone + std::marker::Send + 'static
{
    /// Used to compute the duration of generated data
    fn get_initial_ts(&self) -> Duration;

    /// End of the generated time range, if bounded
    fn get_end_ts(&self) -> Option<Duration> {
        None
    }
}

/// The generator generates timestamp from bins
/// In `net_injection` mode, it trickles the generation
#[derive(Debug, Clone)]
pub struct BinBasedGenerator {
    next_ts: Duration, // the start of the *next* generation window
    initial_ts: Duration,
    remaining_flows: u64,
    lambdas: Vec<f64>,
    current_distrib: Option<Poisson<f64>>,
    total_flow_count: u64,
    time_distrib: Uniform<u64>,
    window_rng: Pcg32,
    flow_rng: Pcg32,
    net_injection: bool,
    remaining_windows: Option<u64>,
    end_ts: Option<Duration>,
    dest_tz_offset: FixedOffset,
}

impl Stage1 for BinBasedGenerator {
    fn get_initial_ts(&self) -> Duration {
        self.initial_ts
    }

    fn get_end_ts(&self) -> Option<Duration> {
        self.end_ts
    }
}

impl Iterator for BinBasedGenerator {
    type Item = SeededData<TimePoint>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining_flows == 0 {
            if self.net_injection {
                // generate the next window one window ahead, i.e. when the last generated one starts
                let deadline = self
                    .next_ts
                    .saturating_sub(Duration::from_secs(WINDOW_WIDTH_IN_SECS));
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                if now > deadline {
                    log::warn!("Generation is too slow");
                } else {
                    thread::sleep(deadline - now);
                }
            }

            let ok = self.start_new_window();
            if !ok {
                // log::info!("{} generated flows", self.total_flow_count);
                return None;
            }
        }
        self.remaining_flows -= 1;
        self.total_flow_count += 1;
        let unix_time = Duration::from_millis(self.time_distrib.sample(&mut self.flow_rng.clone()));
        let date_time = DateTime::from_timestamp_secs(unix_time.as_secs() as i64)
            .unwrap()
            .with_timezone(&self.dest_tz_offset);
        Some(SeededData {
            seed: self.flow_rng.next_u64(),
            data: TimePoint {
                unix_time,
                date_time,
            },
        })
    }
}

fn get_poisson(lambdas: &[f64], dest_tz_offset: FixedOffset, ts: Duration) -> Option<Poisson<f64>> {
    let secs = DateTime::from_timestamp_secs(ts.as_secs() as i64)
        .unwrap()
        .with_timezone(&dest_tz_offset)
        .time()
        .num_seconds_from_midnight();
    // log::info!("Hours since midnight: {}", secs/3600);
    let secs_per_bin = (60 * 60 * 24 / lambdas.len()) as u32;
    let index = ((secs / secs_per_bin) as usize).min(lambdas.len() - 1);
    // return None if lambda is 0
    Poisson::new(lambdas[index]).ok()
}

/// Compute the parameters of the Poisson distribution from the bins
/// If "`flow_per_day`" is None, then simply reuse the values of the bins
/// Otherwise, normalize the bins so their sum is "`flow_per_day`"
fn get_lambdas(flow_per_day: Option<u64>, bins: &[u64]) -> Vec<f64> {
    let bin_count: f64 = bins.len() as f64;
    let window_per_bin: f64 = 60. * 60. * 24. / (WINDOW_WIDTH_IN_SECS as f64) / bin_count;
    match flow_per_day {
        Some(flow_per_day) => {
            let sum: f64 = bins.iter().sum::<u64>() as f64;
            // Lambda is equal to the expected value of the Poisson distribution
            // First, we normalize the bin so the sum of all bins is flow_per_day
            // Then, we divide by the number of windows in one bin
            bins.iter()
                .map(|val| (*val as f64) / sum * (flow_per_day as f64) / window_per_bin)
                .collect()
        }
        None => bins
            .iter()
            .map(|val| (*val as f64) / window_per_bin)
            .collect(),
    }
}

impl BinBasedGenerator {
    pub fn new(
        seed: Option<u64>,
        net_injection: bool,
        flow_per_day: Option<u64>,
        profile: Arc<TimeModel>,
        initial_ts: Duration,
        total_duration: Option<Duration>,
        dest_tz_offset: FixedOffset,
    ) -> Self {
        let next_ts = initial_ts;
        let time_distrib = Uniform::new(
            next_ts.as_millis() as u64,
            next_ts.as_millis() as u64 + 1000 * WINDOW_WIDTH_IN_SECS,
        )
        .unwrap();
        let window_rng = match seed {
            Some(s) => Pcg32::seed_from_u64(s),
            None => Pcg32::from_rng(&mut rand::rng()),
        };
        let remaining_windows = total_duration.map(|d| {
            d.div_duration_f32(Duration::from_secs(WINDOW_WIDTH_IN_SECS))
                .ceil() as u64
        });

        let lambdas = get_lambdas(flow_per_day, &profile.bins);

        let mut generator = BinBasedGenerator {
            net_injection,
            initial_ts,
            next_ts,
            lambdas,
            current_distrib: None, // it will be overwritten
            remaining_flows: 0,
            total_flow_count: 0,
            window_rng,
            flow_rng: Pcg32::seed_from_u64(0), // it will be overwritten
            time_distrib,
            remaining_windows,
            end_ts: remaining_windows
                .map(|w| next_ts + Duration::from_secs(w * WINDOW_WIDTH_IN_SECS)),
            dest_tz_offset,
        };
        generator.start_new_window();
        generator
    }

    #[cfg(feature = "net_injection")]
    pub fn new_for_injection(
        seed: Option<u64>,
        total_duration: Option<Duration>,
        flow_per_day: Option<u64>,
        profile: Arc<TimeModel>,
        deterministic: bool,
    ) -> Self {
        let current_date = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let window_count_since_unix_epoch =
            ((current_date + Duration::from_secs(WINDOW_WIDTH_IN_SECS)).as_secs_f64()
                / (WINDOW_WIDTH_IN_SECS as f64))
                .ceil() as u64;
        let mut window_rng = match seed {
            Some(s) => Pcg32::seed_from_u64(s),
            None => Pcg32::new(0xcafef00dd15ea5e5, 0xa02bdbf7bb3c0a7), // default values from the doc
        };
        if !deterministic {
            // each process should use the same rng at the same time !
            // 2 for a next_u64 call
            window_rng.advance(2 * window_count_since_unix_epoch);
        }
        let next_ts = Duration::from_secs(window_count_since_unix_epoch * WINDOW_WIDTH_IN_SECS);
        let time_distrib = Uniform::new(
            next_ts.as_millis() as u64,
            next_ts.as_millis() as u64 + 1000 * WINDOW_WIDTH_IN_SECS,
        )
        .unwrap();
        let remaining_windows = total_duration.map(|d| {
            d.div_duration_f32(Duration::from_secs(WINDOW_WIDTH_IN_SECS))
                .ceil() as u64
        });
        let lambdas = get_lambdas(flow_per_day, &profile.bins);

        let mut generator = BinBasedGenerator {
            net_injection: true,
            initial_ts: next_ts,
            next_ts,
            lambdas,
            current_distrib: None, // it will be overwritten
            remaining_flows: 0,
            total_flow_count: 0,
            window_rng,
            flow_rng: Pcg32::seed_from_u64(0), // it will be overwritten
            time_distrib,
            remaining_windows,
            end_ts: remaining_windows
                .map(|w| next_ts + Duration::from_secs(w * WINDOW_WIDTH_IN_SECS)),
            dest_tz_offset: *chrono::Local::now().fixed_offset().offset(), // use local timezone with
                                                                           // current offset
        };
        generator.start_new_window();
        generator
    }

    /// Start a new window
    /// Returns "false" it’s not possible
    fn start_new_window(&mut self) -> bool {
        self.flow_rng = Pcg32::seed_from_u64(self.window_rng.next_u64());
        if let Some(ref mut r) = self.remaining_windows {
            if *r == 0 {
                return false;
            }
            *r -= 1;
        }

        self.current_distrib = get_poisson(&self.lambdas, self.dest_tz_offset, self.next_ts);

        if self.current_distrib.is_none() {
            log_once::warn_once!("Time window without any flow according to the time model");
        }

        self.remaining_flows = self
            .current_distrib
            .map_or(0, |s| s.sample(&mut self.flow_rng.clone()) as u64);
        self.time_distrib = Uniform::new(
            self.next_ts.as_millis() as u64,
            self.next_ts.as_millis() as u64 + 1000 * WINDOW_WIDTH_IN_SECS,
        )
        .unwrap();
        self.next_ts += Duration::from_secs(WINDOW_WIDTH_IN_SECS);
        true
    }
}

#[derive(Deserialize, Debug, Clone)]
#[serde(from = "Config")]
pub struct TimeModel {
    bins: Vec<u64>, // we assume the bins start at midnight (in the local dataset timezone)
    metadata: Metadata,
}

impl TimeModel {
    pub fn from_source(m: &models::ModelsSource) -> Result<Self, String> {
        let mut models: Vec<TimeModel> = vec![];
        for s in m.get_time_profiles()? {
            models.push(
                serde_json::from_str(&s)
                    .map_err(|e| format!("Cannot parse the time model: {e}"))?,
            );
        }
        assert!(!models.is_empty());

        let profile = Self::from_list(models);
        log::info!(
            "Time model learned on {} has been loaded",
            profile.metadata.input_file
        );
        Ok(profile)
    }

    fn from_list(mut models: Vec<TimeModel>) -> Self {
        let metadata = Metadata {
            creation_time: "On-the-fly".to_string(),
            input_file: models
                .iter()
                .map(|m| m.metadata.input_file.clone())
                .collect::<Vec<String>>()
                .join(", "),
        };
        // the overall number of packets of the new time model is the sum of the packets of each
        // dataset, but each dataset has an equal weight
        let overall_sum: u64 = models
            .iter()
            .map(|m: &TimeModel| -> u64 { m.bins.iter().sum() })
            .sum();
        let nb_models = models.len() as u64;
        for m in &mut models {
            let sum: u64 = m.bins.iter().sum();
            m.bins = m
                .bins
                .clone()
                .into_iter()
                .map(|v| -> u64 { v * overall_sum / (sum * nb_models) })
                .collect();
        }
        let mut bins: Vec<u64> = vec![];
        assert!(!models.is_empty());
        for i in 0..models[0].bins.len() {
            bins.push(models.iter().map(|m| m.bins[i]).sum());
        }
        TimeModel { bins, metadata }
    }
}

impl From<Config> for TimeModel {
    fn from(c: Config) -> TimeModel {
        TimeModel {
            bins: c.histogram,
            metadata: c.metadata,
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
struct Config {
    histogram: Vec<u64>,
    metadata: Metadata,
}

#[derive(Deserialize, Debug, Clone)]
#[allow(unused)]
struct Metadata {
    creation_time: String,
    input_file: String,
}

/// Generate data and send them progressively to a channel
pub fn run_channel(
    generator: impl Stage1,
    tx_s1: Sender<SeededData<TimePoint>>,
    stats: Arc<Stats>,
) -> Result<(), Box<dyn std::error::Error>> {
    log::trace!("Start S1 (channel)");
    let mut count = 0;
    let initial_ts = generator.get_initial_ts();
    for ts in generator {
        if stats.should_stop() {
            break;
        }
        stats.set_current_duration(
            ts.data.unix_time.as_secs() - initial_ts.as_secs() + 2 * WINDOW_WIDTH_IN_SECS,
        ); // this hack (adding WINDOW_WIDTH_IN_SECS) is just a way to be sure to reach the duration target for the progress bar
        // log::trace!("S1 generates {ts:?}");
        tx_s1.send(ts)?;
        count += 1;
    }
    log::trace!("S1 stops: {count} elements generated");
    Ok(())
}

/// Generate data into a vector
pub fn run_vec(generator: impl Stage1) -> Vec<SeededData<TimePoint>> {
    log::trace!("Start S1 (vec)");
    let mut vector = vec![];
    for ts in generator {
        vector.push(ts);
    }
    log::trace!("S1 stops");
    vector
}
