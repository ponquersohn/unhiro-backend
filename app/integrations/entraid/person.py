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
