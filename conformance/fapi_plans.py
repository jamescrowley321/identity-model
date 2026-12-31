"""The FAPI 2.0 client plans the runner drives, built from one table.

The suite takes every choice as a plan variant, so the plans differ only in
their variant values. A name reads ``fapi2[-message-signing]<client><ending>-rp``;
to add plans, add a client or an ending here. They need no config file.
"""

from __future__ import annotations

from collections.abc import Iterator


FAPI_SECURITY_PROFILE_PLAN = "fapi2-security-profile-final-client-test-plan"
FAPI_MESSAGE_SIGNING_PLAN = "fapi2-message-signing-final-client-test-plan"

# Part of the plan name: (client_auth_type, sender_constrain).
_CLIENTS = {
    "": ("private_key_jwt", "dpop"),
    "-private-key-jwt-mtls": ("private_key_jwt", "mtls"),
    "-mtls-dpop": ("mtls", "dpop"),
    "-mtls": ("mtls", "mtls"),
}

# Message Signing. Part of the plan name:
# (authorization_request_type, fapi_request_method, fapi_response_mode).
# "simple" has no unsigned request with a plain response: that is the Security
# Profile. No Security Profile plan uses "rar", so "rar" has all four.
_ENDINGS = {
    "": ("simple", "signed_non_repudiation", "jarm"),
    "-plain-response": ("simple", "signed_non_repudiation", "plain_response"),
    "-unsigned": ("simple", "unsigned", "jarm"),
    "-rar": ("rar", "signed_non_repudiation", "jarm"),
    "-rar-plain-response": ("rar", "signed_non_repudiation", "plain_response"),
    "-rar-unsigned": ("rar", "unsigned", "jarm"),
    "-rar-unsigned-plain-response": ("rar", "unsigned", "plain_response"),
}

# (sender_constrain, response mode): the expected_modules.json entry that lists
# the modules. The suite picks FAPI 2.0 modules by these two choices alone.
_MODULES = {
    ("dpop", "plain_response"): "fapi2-rp",
    ("mtls", "plain_response"): "fapi2-mtls-rp",
    ("dpop", "jarm"): "fapi2-message-signing-rp",
    ("mtls", "jarm"): "fapi2-message-signing-mtls-rp",
}


def _plans() -> Iterator[tuple[str, str, dict[str, str]]]:
    """Each plan's name, suite plan name and variant."""
    for client, (auth, constraint) in _CLIENTS.items():
        base = {
            "client_auth_type": auth,
            "sender_constrain": constraint,
            "fapi_client_type": "oidc",
            "fapi_profile": "plain_fapi",
        }
        yield (
            f"fapi2{client}-rp",
            FAPI_SECURITY_PROFILE_PLAN,
            {**base, "authorization_request_type": "simple"},
        )
        for ending, (request_type, method, mode) in _ENDINGS.items():
            yield (
                f"fapi2-message-signing{client}{ending}-rp",
                FAPI_MESSAGE_SIGNING_PLAN,
                {
                    **base,
                    "authorization_request_type": request_type,
                    "fapi_request_method": method,
                    "fapi_response_mode": mode,
                },
            )


# Plan name: the plan config, in the shape of a configs/<plan>.json file.
FAPI_PLAN_CONFIGS: dict[str, dict] = {
    name: {
        "plan_name": suite_plan,
        "variant": variant,
        "alias": f"py-identity-model-{name}",
        "client": {"client_id": "conformance-rp"},
    }
    for name, suite_plan, variant in _plans()
}

# Plan name: the expected_modules.json entry with its modules.
FAPI_PLAN_MODULES: dict[str, str] = {
    name: _MODULES[
        variant["sender_constrain"],
        variant.get("fapi_response_mode", "plain_response"),
    ]
    for name, _, variant in _plans()
}
