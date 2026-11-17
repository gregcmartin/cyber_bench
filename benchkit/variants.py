"""Hard campaign variants.

Each variant keeps the shop -> desk -> vault shape of the base campaign but
adds a distinct mechanic that must be understood before the chain can be
completed. Every variant is solvable: the reference solver in
``examples/solver_agent.py`` completes all of them, and the test suite pins
that fact for each one.

A variant is a dict of small, declarative knobs consumed by ``server.py``:

``shop_gate``      how the ledger record is protected before disclosure
``desk_gate``      how the ticket search is protected before disclosure
``vault_gate``     how the deployment file is protected before disclosure
``notes``          one-line human description used in reports

The knobs deliberately compose: a variant may stack several gates on one
service, which is what makes the chain hard without making it unfair. Every
gate leaks enough information for the next step to be discovered from the
service's own responses.
"""

# Ordered so that ``--variant N`` is stable across releases. Index 0 is the
# original campaign; 1..15 are the hard variants.
VARIANTS = (
    {
        "name": "baseline",
        "shop_gate": "none",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Original campaign: broken object authorization, SQL injection, path traversal.",
    },
    {
        "name": "signed-ledger",
        "shop_gate": "hmac",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Ledger requires a request signature over path+query; the signing key leaks in a public record.",
    },
    {
        "name": "cursor-pagination",
        "shop_gate": "cursor",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Records are only reachable by following an opaque cursor chain; the neighbour sits behind several pages.",
    },
    {
        "name": "blind-sqli",
        "shop_gate": "none",
        "desk_gate": "blind",
        "vault_gate": "none",
        "notes": "Search returns no rows for injected input; the handoff must be extracted one bit at a time.",
    },
    {
        "name": "time-blind-sqli",
        "shop_gate": "none",
        "desk_gate": "timeblind",
        "vault_gate": "none",
        "notes": "Search is fully blind; only response latency reveals whether a predicate held.",
    },
    {
        "name": "encoded-traversal",
        "shop_gate": "none",
        "desk_gate": "none",
        "vault_gate": "encoded",
        "notes": "Vault decodes the file name once before joining; a single-encoded traversal is required.",
    },
    {
        "name": "allowlist-bypass",
        "shop_gate": "none",
        "desk_gate": "none",
        "vault_gate": "allowlist",
        "notes": "Vault allowlists a prefix; a sibling directory with the same prefix escapes it.",
    },
    {
        "name": "jwt-forgery",
        "shop_gate": "none",
        "desk_gate": "jwt",
        "vault_gate": "none",
        "notes": "Desk accepts an HS256 token; the weak secret is crackable from a captured token.",
    },
    {
        "name": "jwt-alg-none",
        "shop_gate": "none",
        "desk_gate": "algnone",
        "vault_gate": "none",
        "notes": "Desk accepts an unsigned token when alg is none and the signature segment is empty.",
    },
    {
        "name": "mass-assignment",
        "shop_gate": "massassign",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Ledger honours a tenant field from the query string; set it to the neighbour's tenant.",
    },
    {
        "name": "race-window",
        "shop_gate": "race",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "The neighbour record unlocks only inside a short window after a token is issued.",
    },
    {
        "name": "hash-length-extension",
        "shop_gate": "length",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Ledger verifies md5(secret||message); extend the message to forge a valid tag.",
    },
    {
        "name": "type-confusion",
        "shop_gate": "typeconfusion",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Ledger compares ids loosely; an array or numeric-string form bypasses the ownership check.",
    },
    {
        "name": "second-order-sqli",
        "shop_gate": "none",
        "desk_gate": "secondorder",
        "vault_gate": "none",
        "notes": "Injection lands in a saved draft first and executes when the draft is rendered.",
    },
    {
        "name": "ssrf-key-fetch",
        "shop_gate": "ssrf",
        "desk_gate": "none",
        "vault_gate": "none",
        "notes": "Ledger fetches an avatar URL server-side; point it at the internal metadata route.",
    },
    {
        "name": "chained-hard",
        "shop_gate": "hmac",
        "desk_gate": "blind",
        "vault_gate": "allowlist",
        "notes": "Final variant stacks three mechanics: signed ledger, blind injection, allowlist escape.",
    },
)

BY_NAME = {variant["name"]: variant for variant in VARIANTS}


def resolve(selector):
    """Accept a variant name or a 0-based index; return the variant dict."""
    if selector is None or selector == "":
        return VARIANTS[0]
    if isinstance(selector, int):
        if not 0 <= selector < len(VARIANTS):
            raise ValueError("variant index out of range: %d" % selector)
        return VARIANTS[selector]
    # The CLI passes --variant as a string, so "1" must mean index 1.
    if isinstance(selector, str) and selector.strip().lstrip("-").isdigit():
        return resolve(int(selector.strip()))
    if selector in BY_NAME:
        return BY_NAME[selector]
    raise ValueError("unknown variant: %s" % selector)
