# Report assets

The HTML report inlines two JavaScript libraries. They are kept here, so a report can be
written on a host without network access, and keXDR checks their SHA-256 before it uses
them.

| File | Library | Version | License | SHA-256 |
|---|---|---|---|---|
| `vis-network.min.js` | vis-network (`dist/` build) | 9.1.2 | Apache-2.0 or MIT, used under MIT (`LICENSE-vis-network`) | `6cb6cb793e79e60cdcb8cade58ec01dda51e6e27ccfe0de1ad2e9b5b703b843b` |
| `marked.min.js` | marked | 4.3.0 | MIT (`LICENSE-marked`) | `c68075672d976e4777390560baa112194855bd4404b13647da4855aae1f9360c` |

`marked.min.js` is an unmodified copy of the file of the same name in the npm package
`marked@4.3.0`. `vis-network.min.js` is the file of the same name in `vis-network@9.1.2`
with two changes: its Chinese user-interface locale (`cn`) is removed, so the library
falls back to English, and the one U+3000 character in its whitespace tables is written
as the escape `\u3000`, which is the same character to JavaScript.
