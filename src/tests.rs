use report::fixture::{Composed, LOCATIONS, held_to_its_words};
use report::{Regulations, State};

use crate::Nis2;

#[test]
fn it_names_each_requirement_once_cites_it_and_judges_nothing() {
    held_to_its_words(&Regulations::default().with(Box::new(Nis2)).expect("held"));
}

#[test]
fn each_measure_cites_the_directive_the_swedish_law_and_the_rules_under_it() {
    let composed = Composed::of(LOCATIONS);
    let probed = composed.probed_with(&Nis2);
    let measures: Vec<_> = probed
        .rows()
        .filter(|row| row.citation.starts_with("Article 21(2)"))
        .collect();
    assert_eq!(
        measures.len(),
        10,
        "the measures of Article 21(2) Xmip touches"
    );
    for row in measures {
        for cited in ["2 kap. 3 §", "MCFFS 2026:11", "2024/2690"] {
            assert!(
                row.citation.contains(cited),
                "{}: {}",
                row.name,
                row.citation
            );
        }
    }
}

#[test]
fn what_a_node_shows_is_evidence_and_the_entitys_duties_gaps() {
    let composed = Composed::of(&format!(
        "{LOCATIONS}[audit]\nstorage = \"sqlite\"\nconnection = \"a.sqlite\"\n"
    ));
    let probed = composed.probed_with(&Nis2);
    let evidence: Vec<&str> = probed
        .rows()
        .filter(|row| row.state == State::Evidence)
        .map(|row| row.name)
        .collect();
    assert_eq!(
        evidence,
        [
            "Security events logged",
            "Nothing sent unasked",
            "Who holds the keys",
            "Access by role",
            "Unique identities",
        ]
    );
    assert_eq!(probed.tally().not_applicable, 0);
}
