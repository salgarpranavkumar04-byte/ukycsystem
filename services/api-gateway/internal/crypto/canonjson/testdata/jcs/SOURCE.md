# RFC 8785 conformance vectors

Fetched verbatim on 2026-09-16 from the reference implementation repository that
RFC 8785 cites:

    https://github.com/cyberphone/json-canonicalization
    testdata/input/<name>.json  ->  input-<name>.json
    testdata/output/<name>.json -> output-<name>.json

Six pairs: `arrays`, `french`, `structures`, `unicode`, `values`, `weird`.

They are vendored rather than fetched at test time so the suite runs offline and
so a change upstream cannot silently change what this repository claims to pass.

`values.json` is the floating-point suite. It is run against the `RFC8785`
profile, which allows floats. The `Strict` profile this system actually signs
with rejects every number in it, and a separate test asserts exactly that.
