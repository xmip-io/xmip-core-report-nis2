#![forbid(unsafe_code)]
//! NIS2, Directive (EU) 2022/2555, as Sweden's cybersäkerhetslag
//! (2025:1506) transposes it, with the rules made under it — MCF's MCFFS
//! 2026:11 on security measures and the management's training — and the
//! Commission's Implementing Regulation (EU) 2024/2690 (ADR-0072, amendment
//! 2026-12-09). This module cites all four, so no other repeats them.
//!
//! An essential or important entity takes appropriate and proportionate
//! technical, operational and organizational measures to manage the risks
//! to its network and information systems (Article 21(1)), the ten of
//! Article 21(2), which 2 kap. 3 § cybersäkerhetslagen, in force since
//! 2026-01-15, names in ten points; reports a significant incident in
//! stages (Article 23(4); 2 kap. 5–8 §§); and its management follows
//! training (Article 20(2); 2 kap. 4 §). MCFFS 2026:11, decided 2026-06-15
//! and in force since 2026-10-01 under 38 § 5 and 39 § 1
//! cybersäkerhetsförordningen (2025:1507), says the measures in detail; it
//! asks of digital infrastructure, digital providers, managed service
//! providers and the other entities Article 1 of Implementing Regulation
//! (EU) 2024/2690 names only the management's training, since that
//! Regulation of 2024-10-17 sets their measures in its Annex. So each
//! requirement cites the Directive, the Swedish law, MCFFS 2026:11 and the
//! Annex point of 2024/2690 that ask it. FRA's NCSC took
//! over MCF's tasks under the law on 2026-07-01. Two amendments of the
//! Directive are pending, COM(2026) 13 and the Digital Omnibus, COM(2025)
//! 837; neither is adopted.
//!
//! What a node's configuration shows is probed: the audit, who is known
//! and holds which role, the keys and the wire, nothing sent unasked. The
//! rest is a gap closed outside Xmip today, never guessed.

use report::encryption_in_transit::EncryptionInTransit;
use report::{Regulation, Requirement};
use report_exposure::{Exposure, Reach};
use report_safeguard::{Audited, Backup, Duty, Identified, Patched, Retained, Roles, SecondFactor};

/// NIS2.
#[derive(Clone, Copy, Debug)]
pub struct Nis2;

const REQUIREMENTS: &[&dyn Requirement] = &[
    &Duty {
        name: "Incident handling",
        citation: "Article 21(2)(b); 2 kap. 3 § 2 cybersäkerhetslagen (2025:1506); 3 kap. 17 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 3",
        says: "Xmip audits every failure of every program and shows each Location's health \
               (ADR-0062), which handling an incident reads. Detecting, analyzing, containing \
               and responding to an incident, by the entity's own procedure, is done outside \
               Xmip.",
        action: "Handle each incident by the entity's procedure, reading what Xmip audited and \
                 what each Location's health shows.",
    },
    &Audited {
        name: "Security events logged",
        citation: "Article 21(2)(b); 2 kap. 3 § 2 cybersäkerhetslagen (2025:1506); 4 kap. 21 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 3.2",
    },
    &Retained {
        name: "Logs kept",
        citation: "4 kap. 21 § MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, \
                   point 3.2",
        asks: "4 kap. 21 § MCFFS 2026:11 asks the logs protected and kept as long as they are \
               needed, and Implementing Regulation (EU) 2024/2690 asks them kept for a period \
               set in advance.",
        keep: "Keep each node's audit for the period the entity's policy sets, on storage the \
               entity protects.",
    },
    &Duty {
        name: "Significant incidents reported",
        citation: "Article 23(4)(a) to (d); 2 kap. 5–8 §§ cybersäkerhetslagen (2025:1506)",
        says: "Reporting a significant incident to the CSIRT — an early warning within 24 hours \
               of becoming aware of it, an incident notification within 72 hours and a final \
               report within a month — is the entity's, outside Xmip.",
        action: "Report each significant incident to the CSIRT in the stages and times Article \
                 23(4) and 2 kap. 5–8 §§ cybersäkerhetslagen set.",
    },
    &Backup {
        citation: "Article 21(2)(c); 2 kap. 3 § 3 cybersäkerhetslagen (2025:1506); 4 kap. 28 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 4.2",
    },
    &Exposure {
        reach: Reach::Unasked,
        citation: "Article 21(2)(d); 2 kap. 3 § 4 cybersäkerhetslagen (2025:1506); 4 kap. 1 och \
                   4 §§ MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 5.1",
    },
    &Patched {
        citation: "Article 21(2)(e); 2 kap. 3 § 5 cybersäkerhetslagen (2025:1506); 4 kap. 5 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 6.10",
    },
    &Exposure {
        reach: Reach::Keys,
        citation: "Article 21(2)(h); 2 kap. 3 § 8 cybersäkerhetslagen (2025:1506); 4 kap. 25 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 9.2",
    },
    &EncryptionInTransit {
        citation: "Article 21(2)(h); 2 kap. 3 § 8 cybersäkerhetslagen (2025:1506); 4 kap. 25 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 9.1",
    },
    &Roles {
        citation: "Article 21(2)(i); 2 kap. 3 § 9 cybersäkerhetslagen (2025:1506); 4 kap. 14 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 11",
    },
    &Identified {
        citation: "Article 21(2)(i); 2 kap. 3 § 9 cybersäkerhetslagen (2025:1506); 4 kap. 14 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 11.5",
    },
    &SecondFactor {
        citation: "Article 21(2)(j); 2 kap. 3 § 10 cybersäkerhetslagen (2025:1506); 4 kap. 17 § \
                   MCFFS 2026:11; Implementing Regulation (EU) 2024/2690, Annex, point 11.7",
    },
    &Duty {
        name: "The management trained",
        citation: "Article 20(2); 2 kap. 4 § cybersäkerhetslagen (2025:1506); 2 kap. 1 § MCFFS \
                   2026:11",
        says: "The training of the entity's management in the security measures is the \
               entity's, outside Xmip.",
        action: "Have the members of the entity's management follow training in the security \
                 measures, as 2 kap. 4 § cybersäkerhetslagen asks.",
    },
];

impl Regulation for Nis2 {
    fn name(&self) -> &'static str {
        "NIS2"
    }

    fn title(&self) -> &'static str {
        "Directive (EU) 2022/2555, NIS2, as cybersäkerhetslagen (2025:1506) transposes it, with \
         MCFFS 2026:11 and Implementing Regulation (EU) 2024/2690"
    }

    fn requirements(&self) -> &[&dyn Requirement] {
        REQUIREMENTS
    }
}

#[cfg(test)]
mod tests;
