// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! # Event log parsing
//!
//! Parse an event log describing the different steps taken by the VMM and
//! boot loaders, and reconstruct the RIM and REM. This can be used by a
//! verifier to construct the reference values dynamically.
//!
//! Example
//! ```rust,no_run
//! use std::fs;
//! use cca_realm_measurements::Realm;
//! use cca_measurements_log::{EventLogParser, MeasurementImages};
//!
//! // Collect the digests of images loaded into the Realm with:
//! // # sha256sum /path/to/image/dir/* > /tmp/images.digests
//! let images = MeasurementImages::from_checksums("/tmp/images.digests")
//!     .unwrap();
//!
//! // Obtain the raw event log from a running Realm:
//! let raw_tcg_log = fs::read("/sys/kernel/tsm/ccel").unwrap();
//!
//! let mut realm = Realm::new();
//!
//! EventLogParser::new()
//!     .images(images)
//!     .parse_tcg_log(&raw_tcg_log, &mut realm);
//!
//! // If everything went well, display the RIM and REMs:
//! println!("Measurements: {:?}", realm.measurements);
//! ```

mod event_log;

pub use event_log::{EventLogError, EventLogParser, MeasurementImages};
