from app.services.mitre import mitre_for


def test_known_categories_map_to_techniques():
    assert mitre_for("DoS") == ("T1498", "Impact")
    assert mitre_for("Reconnaissance") == ("T1595", "Reconnaissance")
    assert mitre_for("Brute Force")[0] == "T1110"


def test_unknown_values_are_safe():
    assert mitre_for("Normal") == ("", "")
    technique, tactic = mitre_for("Unseen / unusual behaviour")
    assert technique == ""
    assert tactic == "Unusual behaviour"
    assert mitre_for("something-new") == ("", "")
