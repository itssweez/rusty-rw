use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{Timestamp, tz::TimeZone};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule(Frequency);

#[derive(Clone, Debug, Eq, PartialEq)]
enum Frequency {
    Every(Duration),
    Calendar(Calendar),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Calendar {
    zone: TimeZone,
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    either_day: bool,
}

impl Schedule {
    pub fn parse(expr: &str) -> Result<Self> {
        parse(expr)
            .map(Self)
            .context("geodata.cron: invalid schedule")
    }

    pub fn delay(&self) -> Option<Duration> {
        self.after(Timestamp::now())
    }

    fn after(&self, now: Timestamp) -> Option<Duration> {
        match &self.0 {
            Frequency::Every(delay) => Some(*delay),
            Frequency::Calendar(calendar) => calendar.after(now),
        }
    }
}

impl Calendar {
    fn after(&self, now: Timestamp) -> Option<Duration> {
        let zone = &self.zone;
        // Xray counts five calendar years from the upcoming second in the chosen zone.
        let start = Timestamp::from_second(now.as_second() + 1)
            .ok()?
            .to_zoned(zone.clone());
        let mut date = start.date();
        while date.year() <= start.year() + 5 {
            let dom = self.days & (1 << date.day()) != 0;
            let dow = self.weekdays & (1 << date.weekday().to_sunday_zero_offset()) != 0;
            let matches = if self.either_day {
                dom || dow
            } else {
                dom && dow
            };
            if matches && self.months & (1 << date.month()) != 0 {
                for hour in 0..24 {
                    if self.hours & (1 << hour) == 0 {
                        continue;
                    }
                    for minute in 0..60 {
                        if self.minutes & (1 << minute) == 0 {
                            continue;
                        }
                        let civil = date.at(hour, minute, 0, 0);
                        if civil < start.datetime() {
                            continue;
                        }
                        let target = zone.to_zoned(civil).ok()?;
                        let mut at = target.timestamp();
                        if target.datetime() != civil {
                            // A skipped wall time runs at the first instant after the gap.
                            at = zone
                                .preceding(at.checked_add(Duration::from_secs(1)).ok()?)
                                .next()?
                                .timestamp();
                        }
                        if at > now {
                            return Some(at.duration_since(now).unsigned_abs());
                        }
                    }
                }
            }
            date = date.tomorrow().ok()?;
        }
        None
    }
}

fn parse(expr: &str) -> Option<Frequency> {
    if expr.encode_utf16().take(257).count() > 256 {
        return None;
    }
    let (zone, cron) = match expr
        .strip_prefix("TZ=")
        .or_else(|| expr.strip_prefix("CRON_TZ="))
    {
        Some(rest) => {
            let (name, cron) = rest.split_once(char::is_whitespace)?;
            let zone = if name == "Local" {
                TimeZone::system()
            } else {
                TimeZone::get(name).ok()?
            };
            (zone, cron.trim_start())
        }
        None => (TimeZone::system(), expr),
    };
    if let Some(duration) = cron.strip_prefix("@every ") {
        return interval(duration).map(Frequency::Every);
    }
    let mut fields = match cron {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        other => other,
    }
    .split_whitespace();
    let (minutes, _) = field(fields.next()?, 0, 59, &[])?;
    let (hours, _) = field(fields.next()?, 0, 23, &[])?;
    let (days, any_day) = field(fields.next()?, 1, 31, &[])?;
    let (months, _) = field(
        fields.next()?,
        1,
        12,
        &[
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ],
    )?;
    let (weekdays, any_weekday) = field(
        fields.next()?,
        0,
        6,
        &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
    )?;
    if fields.next().is_some() {
        return None;
    }
    Some(Frequency::Calendar(Calendar {
        zone,
        minutes,
        hours,
        days,
        months,
        weekdays,
        // Explicit day fields are ORed, even for a range covering every day.
        either_day: !any_day && !any_weekday,
    }))
}

fn field(text: &str, min: u8, max: u8, names: &[&str]) -> Option<(u64, bool)> {
    let value = |s: &str| {
        if let Some(index) = names.iter().position(|name| s.eq_ignore_ascii_case(name)) {
            return Some(min + index as u8);
        }
        let n = s.parse::<u8>().ok()?;
        (!s.starts_with('+') && (min..=max).contains(&n)).then_some(n)
    };
    let mut bits = 0;
    let mut wildcard = false;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) if !step.starts_with('+') => (range, step.parse::<usize>().ok()?),
            Some(_) => return None,
            None => (part, 1),
        };
        let (lo, hi) = if matches!(range, "*" | "?") {
            wildcard |= step == 1;
            (min, max)
        } else if let Some((lo, hi)) = range.split_once('-') {
            (value(lo)?, value(hi)?)
        } else {
            let lo = value(range)?;
            (lo, if part.contains('/') { max } else { lo })
        };
        if lo > hi || step == 0 {
            return None;
        }
        for i in (lo..=hi).step_by(step) {
            bits |= 1 << i;
        }
    }
    Some((bits, wildcard))
}

fn interval(text: &str) -> Option<Duration> {
    let mut rest = text.strip_prefix('+').unwrap_or(text);
    let mut nanos = 0.0;
    while !rest.is_empty() {
        let number = |c: char| c.is_ascii_digit() || c == '.';
        let end = rest.find(|c| !number(c))?;
        let amount = rest[..end].parse::<f64>().ok()?;
        rest = &rest[end..];
        let end = rest.find(number).unwrap_or(rest.len());
        nanos += amount
            * match &rest[..end] {
                "h" => 3.6e12,
                "m" => 6e10,
                "s" => 1e9,
                "ms" => 1e6,
                "us" | "µs" | "μs" => 1e3,
                "ns" => 1.0,
                _ => return None,
            };
        rest = &rest[end..];
    }
    // Xray uses signed nanoseconds and truncates the final interval to seconds.
    (6e10..i64::MAX as f64)
        .contains(&nanos)
        .then(|| Duration::from_secs(nanos as u64 / 1_000_000_000))
}
