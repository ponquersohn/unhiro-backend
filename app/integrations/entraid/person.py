"""Person resolution shared by Entra directory, owner and consent imports."""


def person_key(user):
    upn = (user.get("user_principal_name") or user.get("userPrincipalName")
           or user.get("upn") or "").strip().lower()
    mail = (user.get("mail") or "").strip().lower()
    kind = user.get("user_type") or user.get("userType") or ""
    state = user.get("external_user_state") or user.get("externalUserState") or ""
    if kind.lower() == "guest" or "#ext#" in upn:
        # Compare forward: decoding underscores in an external UPN is ambiguous.
        if (state.lower() == "accepted" and mail.count("@") == 1
                and all(mail.split("@")) and upn.startswith(mail.replace("@", "_") + "#ext#@")):
            return mail
        return upn or None
    return upn or mail or None


# Partial records (especially consent principals) must not undo a directory match.
# The subquery preserves the outer user count even when there is no usable key.
LINK_PERSON = """
CALL (u, personKey, authoritative) {
    WITH u, personKey, authoritative WHERE personKey IS NOT NULL
    OPTIONAL MATCH (old:Persona {kind:'person'})-[prior:HAS_IDENTITY]->(u)
    WITH u, personKey, authoritative, collect(prior) AS links, collect(old) AS previous
    WHERE authoritative OR size(links) = 0
    MERGE (p:Persona {id:personKey})
    ON CREATE SET p.kind='person', p.created_at=datetime()
    WITH u,p,links,previous WHERE p.kind='person'
    SET p.updated_at=datetime(), p.last_seen_at=datetime()
    FOREACH (link IN [r IN links WHERE startNode(r) <> p] | DELETE link)
    MERGE (p)-[r:HAS_IDENTITY]->(u)
    ON CREATE SET r.matched_by='email'
    SET r.updated_at=datetime()
    WITH p,previous UNWIND previous AS orphan
    WITH p,orphan WHERE orphan <> p AND NOT (orphan)--()
    DELETE orphan
}
"""
