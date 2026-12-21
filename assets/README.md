# Report assets

The HTML report inlines two JavaScript libraries. They are kept here, so a report can be
written on a host without network access, and keXDR checks their SHA-256 before it uses
them.

| File | Library | Version | License | SHA-256 |
|---|---|---|---|---|
| `vis-network.min.js` | vis-network (`dist/` build) | 9.1.2 | Apache-2.0 or MIT, used under MIT (`LICENSE-vis-network`) | `6e30a2350474cdf92a0932c6d55b8adcb91929066817ed3eec7b87907a4612f3` |
| `marked.min.js` | marked | 4.3.0 | MIT (`LICENSE-marked`) | `c68075672d976e4777390560baa112194855bd4404b13647da4855aae1f9360c` |

Both files are unmodified copies of the files of the same name in the npm packages
`vis-network@9.1.2` and `marked@4.3.0`.
