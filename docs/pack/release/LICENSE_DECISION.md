# License decision

**Recommendation: Apache License 2.0.** This is an engineering recommendation, not legal advice; the maintainers should confirm with counsel before the first release.

| Consideration | Apache-2.0 | MIT |
| --- | --- | --- |
| Enterprise adoption | Widely approved by corporate open-source policies; explicit terms reduce review friction for RL teams at large companies | Also widely approved; shortest license text |
| Patent terms | Express patent license from contributors, with termination for patent litigation | No express patent grant |
| Contributor friendliness | Section 5 states that contributions are under the same license unless stated otherwise; works with a DCO sign-off | Simplest; contribution terms implicit |
| Attribution and notices | Requires preserving NOTICE files and stating changes | Requires preserving the copyright and permission notice |
| Ecosystem norms | Common across infrastructure projects; MCP ecosystem projects use both | Very common for small libraries and many MCP servers |
| Compatibility | Compatible with GPLv3 (not GPLv2); fine for permissive downstream use | Compatible with nearly everything |

Why Apache-2.0 for Boundary: Boundary hopes to become infrastructure that environment vendors and RL teams embed (evidence format, adapters, CI use). The explicit patent grant and contribution terms matter more for that audience than MIT's brevity. If the maintainers prefer MIT for simplicity, nothing in the architecture depends on the choice.

Contribution process recommendation: Developer Certificate of Origin (sign-off) rather than a CLA, to keep contribution friction low.

---

[Pack overview](../README.md) · [Start here](../START_HERE.md) · [All files](../FILE_INDEX.md)
