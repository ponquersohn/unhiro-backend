from app.integrations.entraid.person import person_key


def test_accepted_guest_matches_member_across_case_and_underscores():
    member = {"userPrincipalName": " A_B@Example.org "}
    guest = {"user_type": "Guest", "external_user_state": "Accepted",
             "user_principal_name": "a_b_example.org#EXT#@tenant.example",
             "mail": "A_B@example.org"}
    assert person_key(guest) == person_key(member) == "a_b@example.org"
    for override in ({"external_user_state": "PendingAcceptance"},
                     {"external_user_state": None}, {"mail": "other@example.org"}):
        assert person_key(guest | override) == guest["user_principal_name"].lower()


def test_sparse_records():
    assert person_key({"upn": "USER@example.org"}) == "user@example.org"
    assert person_key({"userType": "Guest", "mail": "user@example.org"}) is None
    assert person_key({}) is None
