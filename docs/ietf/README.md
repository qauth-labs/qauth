# Internet-Draft staging copy (temporary)

`draft-ayan-jose-parallel-hybrid-jws.md` is the source of the individual JOSE
Internet-Draft `draft-ayan-jose-parallel-hybrid-jws-00` (#740): the parallel
hybrid JWS of ADR-005, under the identifier `urn:qauth:jws:parallel-hybrid:v1-rc.0`.

This directory is temporary. The draft source, its build and its `idnits` job
live in the `qauth-labs/ietf-drafts` repository, which also adds the author's
name and address to the front matter. The directory moves there and is deleted
from this branch before it merges.

What stays in this repository: the code (`libs/core/crypto`), the header
member names, and the test vectors the draft's appendix shows
(`test-vectors/pqc/parallel-hybrid-jws.json`).

- Build: kramdown-rfc, then xml2rfc, with the reference metadata resolved
  offline.
- Appendix: `vectors-appendix.py` fills the three marked blocks of Appendix A
  from the vector file, so the draft and the vectors never differ:

  ```bash
  python3 docs/ietf/vectors-appendix.py \
    test-vectors/pqc/parallel-hybrid-jws.json \
    docs/ietf/draft-ayan-jose-parallel-hybrid-jws.md
  ```
