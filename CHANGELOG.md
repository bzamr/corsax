# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

- - -
## [v0.18.1](https://github.com/bzamr/corsax/compare/3dbc74151df5aaeea180d4d18b4ad222cec4395e..v0.18.1) - 2027-01-01
#### Bug Fixes
- (**connection**) pass schema params on start (#28) - ([3dbc741](https://github.com/bzamr/corsax/commit/3dbc74151df5aaeea180d4d18b4ad222cec4395e)) - Amirreza

- - -

## [v0.18.0](https://github.com/bzamr/corsax/compare/3d0cb13f0a713033d2d9e280c58c3e966adff6f7..v0.18.0) - 2027-01-01
#### Features
- (**locations**) add plugin location selector (#27) - ([3d0cb13](https://github.com/bzamr/corsax/commit/3d0cb13f0a713033d2d9e280c58c3e966adff6f7)) - Amirreza

- - -

## [v0.17.0](https://github.com/bzamr/corsax/compare/e2f2520af63ed9fdafd43ba300decc342e105d3f..v0.17.0) - 2027-01-01
#### Features
- (**settings**) add plugin settings and actions (#26) - ([e2f2520](https://github.com/bzamr/corsax/commit/e2f2520af63ed9fdafd43ba300decc342e105d3f)) - Amirreza

- - -

## [v0.16.0](https://github.com/bzamr/corsax/compare/30e4489595357d32e490dc3969440adbae955841..v0.16.0) - 2026-12-31
#### Features
- (**ui**) rebuild app shell on a shared component crate (#25) - ([ecd7147](https://github.com/bzamr/corsax/commit/ecd71474e7f3612aef9a1b828ee33dda652e7439)) - Amirreza
#### Documentation
- lock architecture rules and add ADR-0007 for hexagonal workspace (#20) - ([6cae3ec](https://github.com/bzamr/corsax/commit/6cae3ec0b04f83ca717cc4d845d13ab542a0bb12)) - Amirreza
- enhance documentation with agent context and architecture details (#18) - ([30e4489](https://github.com/bzamr/corsax/commit/30e4489595357d32e490dc3969440adbae955841)) - Amirreza
#### Refactoring
- refactor module structure and restore Android platform gates (#24) - ([c0cb830](https://github.com/bzamr/corsax/commit/c0cb830c201446bbef9a8299b8596d1c788eabeb)) - Amirreza
- split store and app shell into modules below line caps (#23) - ([1eb7a2d](https://github.com/bzamr/corsax/commit/1eb7a2dca101a7813ea7aace8ee132d2e511414f)) - Amirreza
- extract crates/corsax-telemetry (#22) - ([3fabe95](https://github.com/bzamr/corsax/commit/3fabe954f78cecc0df7f8dff3d4559b598e80362)) - Amirreza
- extract crates/corsax-storage (#21) - ([b4f0d48](https://github.com/bzamr/corsax/commit/b4f0d48ea3a0b40df4ad81a3f6df84571983cd0f)) - Amirreza
- clean up dead code and duplicate storage (#19) - ([5fd6e1f](https://github.com/bzamr/corsax/commit/5fd6e1ff8c1ec73df9baae036f62c3cc36de70f1)) - Amirreza

- - -

## [v0.15.0](https://github.com/bzamr/corsax/compare/71d3d9309656a1060534fad55b1cbe85f2721e60..v0.15.0) - 2026-12-28
#### Features
- (**lifecycle**) add app lifecycle controls and privacy-safe logging (#17) - ([71d3d93](https://github.com/bzamr/corsax/commit/71d3d9309656a1060534fad55b1cbe85f2721e60)) - Amirreza

- - -

## [v0.14.0](https://github.com/bzamr/corsax/compare/81268d25f9f57a6876518f040c6ada599cba7049..v0.14.0) - 2026-12-28
#### Features
- (**telemetry**) add host-owned live telemetry backend (#16) - ([81268d2](https://github.com/bzamr/corsax/commit/81268d25f9f57a6876518f040c6ada599cba7049)) - Amirreza

- - -

## [v0.13.0](https://github.com/bzamr/corsax/compare/dc922702defd45c584248925605dd2a3b4d545ea..v0.13.0) - 2026-12-27
#### Features
- (**schema**) add plugin schema engine and optional SDK types (#15) - ([dc92270](https://github.com/bzamr/corsax/commit/dc922702defd45c584248925605dd2a3b4d545ea)) - Amirreza

- - -

## [v0.12.0](https://github.com/bzamr/corsax/compare/c5a3221d96ca85a8876448e4b1b27f5faf7fabc2..v0.12.0) - 2026-12-27
#### Features
- (**cxp**) add package install update and remove (#14) - ([c5a3221](https://github.com/bzamr/corsax/commit/c5a3221d96ca85a8876448e4b1b27f5faf7fabc2)) - Amirreza

- - -

## [v0.11.0](https://github.com/bzamr/corsax/compare/0f645f480bc74a9804143d5524b26d3653b0b906..v0.11.0) - 2026-12-27
#### Features
- (**storage**) add host secret store and plugin file helpers (#13) - ([0f645f4](https://github.com/bzamr/corsax/commit/0f645f480bc74a9804143d5524b26d3653b0b906)) - Amirreza

- - -

## [v0.10.0](https://github.com/bzamr/corsax/compare/09b90a16007e07919d8fc4f0f8591ef71947ef7d..v0.10.0) - 2026-12-27
#### Features
- (**storage**) add managed .corsax layout and legacy migration (#12) - ([16b288e](https://github.com/bzamr/corsax/commit/16b288e6197efe132f1b45c821580c42c027c312)) - Amirreza
#### Documentation
- document plugin storage, schema, and packaging (#11) - ([df24a60](https://github.com/bzamr/corsax/commit/df24a60f7dc13402b7f9489185d0e595ba1c2c9e)) - Amirreza
#### Refactoring
- refactor dependencies and improve documentation for desktop features (#10) - ([09b90a1](https://github.com/bzamr/corsax/commit/09b90a16007e07919d8fc4f0f8591ef71947ef7d)) - Amirreza

- - -

## [v0.9.0](https://github.com/bzamr/corsax/compare/8227ff05c25359a3371fa72f39fe94c73688637e..v0.9.0) - 2026-12-27
#### Features
- (**android**) add Android VpnService and plugin APK support (#9) - ([8227ff0](https://github.com/bzamr/corsax/commit/8227ff05c25359a3371fa72f39fe94c73688637e)) - Amirreza

- - -

## [v0.8.0](https://github.com/bzamr/corsax/compare/e981adb19a9b9bdcf5fb1b94d8f970ebc6f5ec54..v0.8.0) - 2026-12-27
#### Features
- enhance plugin validation, authorization, and UI setup features (#8) - ([e981adb](https://github.com/bzamr/corsax/commit/e981adb19a9b9bdcf5fb1b94d8f970ebc6f5ec54)) - Amirreza

- - -

## [v0.7.0](https://github.com/bzamr/corsax/compare/9b3a993eea26e65e1458698fb2c02c06e460d76c..v0.7.0) - 2026-12-26
#### Features
- implement RouteMode enum and TUN device management features (#7) - ([9b3a993](https://github.com/bzamr/corsax/commit/9b3a993eea26e65e1458698fb2c02c06e460d76c)) - Amirreza

- - -

## [v0.6.0](https://github.com/bzamr/corsax/compare/9dd229db2645a58235c6c39e81bacddf815d2268..v0.6.0) - 2026-12-26
#### Features
- implement least-privilege tun mode and network helper daemon (#6) - ([9dd229d](https://github.com/bzamr/corsax/commit/9dd229db2645a58235c6c39e81bacddf815d2268)) - Amirreza

- - -

## [v0.5.0](https://github.com/bzamr/corsax/compare/d120aac7950d107fe35f74c433c625cb2b676bf6..v0.5.0) - 2026-12-25
#### Features
- add --config JSON input for plugin start params (#5) - ([d120aac](https://github.com/bzamr/corsax/commit/d120aac7950d107fe35f74c433c625cb2b676bf6)) - Amirreza

- - -

## [v0.4.0](https://github.com/bzamr/corsax/compare/6bbec05a4fa6918054b73eed3dc50e31c9a77772..v0.4.0) - 2026-12-25
#### Features
- add tray icon and connection window with plugin harness (#4) - ([6bbec05](https://github.com/bzamr/corsax/commit/6bbec05a4fa6918054b73eed3dc50e31c9a77772)) - Amirreza

- - -

## [v0.3.1](https://github.com/bzamr/corsax/compare/13abb76d52ef0c1cdb96897e068bf6234abb3ac2..v0.3.1) - 2026-12-24
#### Bug Fixes
- sync lockfile and build number on bump - ([13abb76](https://github.com/bzamr/corsax/commit/13abb76d52ef0c1cdb96897e068bf6234abb3ac2)) - Amirreza

- - -

## [v0.3.0](https://github.com/bzamr/corsax/compare/b23384c48edbb509c183d33f1a2ca5b9859d47af..v0.3.0) - 2026-12-24
#### Features
- (**core**) add plugin host crate (#3) - ([b23384c](https://github.com/bzamr/corsax/commit/b23384c48edbb509c183d33f1a2ca5b9859d47af)) - Amirreza

- - -

## [v0.2.0](https://github.com/bzamr/corsax/compare/c92c6c6caf7c06193a5096ba11fa6dce89ad5ec7..v0.2.0) - 2026-12-24
#### Features
- (**plugin-sdk**) add plugin protocol spec and SDK crate (#2) - ([bf449d4](https://github.com/bzamr/corsax/commit/bf449d41407c88619682307436912173f91cbc61)) - Amirreza
#### Documentation
- add copilot instructions and pr title validation workflow - ([54bb867](https://github.com/bzamr/corsax/commit/54bb86758cce76d55f1a58741acb494ce7ed14ca)) - Amirreza
- add ADR documentation - ([f1b05a2](https://github.com/bzamr/corsax/commit/f1b05a26bb7883fb820355781fedfa54956486e6)) - Amirreza
#### Continuous Integration
- (**release**) update artifact action versions - ([c92c6c6](https://github.com/bzamr/corsax/commit/c92c6c6caf7c06193a5096ba11fa6dce89ad5ec7)) - Amirreza

- - -

## [v0.1.0](https://github.com/bzamr/corsax/compare/4f23095cdd766e13d324f2a34f435aba334431f3..v0.1.0) - 2026-12-23
#### Features
- (**ci**) add CI workflow configuration - ([6c03c47](https://github.com/bzamr/corsax/commit/6c03c470ec9ef9fcfcedb86dc589658130c00f13)) - Amirreza
- (**cog**) add cog.toml configuration file - ([002cb1f](https://github.com/bzamr/corsax/commit/002cb1fd9333eaa7ed769956286859bebcbecf83)) - Amirreza
- (**release**) unify release workflow for branches and tags - ([c69cda7](https://github.com/bzamr/corsax/commit/c69cda7b6751dc99dd947c811f4252c32bc8b36a)) - Amirreza
- (**release**) add release workflow for multi-platform builds - ([59c4fbd](https://github.com/bzamr/corsax/commit/59c4fbdce8c1f5fd4ad48d55d4f1ba426a72114e)) - Amirreza
- (**version**) add sync-version.sh script - ([9f2a4e8](https://github.com/bzamr/corsax/commit/9f2a4e89c522f92e51269f8154df35e622f0f54b)) - Amirreza
#### Continuous Integration
- (**release**) use ci bump profile - ([cb08cde](https://github.com/bzamr/corsax/commit/cb08cde95c6b94b93ed134089c625704129e04ee)) - Amirreza
#### Miscellaneous Chores
- add `Apache License 2.0` - ([ab3dca9](https://github.com/bzamr/corsax/commit/ab3dca94cb3a351079d0902c5a54771afbb50e5a)) - Amirreza
- align lefthook with NSH checks - ([b2c6424](https://github.com/bzamr/corsax/commit/b2c64243ad0e1045c38b1acfec8816809829da78)) - Amirreza
- initial commit - ([4f23095](https://github.com/bzamr/corsax/commit/4f23095cdd766e13d324f2a34f435aba334431f3)) - Amirreza

- - -

Changelog generated by [cocogitto](https://github.com/cocogitto/cocogitto).