# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

- - -
## [v0.18.0](https://github.com/bzamr/corsax/compare/119d4713363ff823e59151c4fa00322127bee130..v0.18.0) - 2026-12-17
#### Features
- Add plugin scaffolding wizard and brand app with Corsax logo (#25) - ([119d471](https://github.com/bzamr/corsax/commit/119d4713363ff823e59151c4fa00322127bee130)) - Amirreza

- - -

## [v0.17.0](https://github.com/bzamr/corsax/compare/e4c3ae7a14fe123c83277e90747f02d98846972c..v0.17.0) - 2026-12-17
#### Features
- dev-build-speedups (#24) - ([e4c3ae7](https://github.com/bzamr/corsax/commit/e4c3ae7a14fe123c83277e90747f02d98846972c)) - Amirreza

- - -

## [v0.16.0](https://github.com/bzamr/corsax/compare/a34e4b5f0b129d36bdcaad5699745e898bb3ad87..v0.16.0) - 2026-12-17
#### Features
- (**app**) add System DNS (Always-On) toggle - ([b48240c](https://github.com/bzamr/corsax/commit/b48240c6be52c9570f12bb4e30016e576275d1d6)) - Amirreza
- (**app**) add reset button for DNS settings - ([eb86f2f](https://github.com/bzamr/corsax/commit/eb86f2fe8a40ac17459bcd32c524e364d0532db4)) - Amirreza
- (**arch**) add PKGBUILD for corsax, cli and netd - ([1598254](https://github.com/bzamr/corsax/commit/1598254222005d60c2bf76dadb69424657d14628)) - Amirreza
#### Bug Fixes
- (**netd**) grant CAP_CHOWN, bind dual loopback DNS - ([a34e4b5](https://github.com/bzamr/corsax/commit/a34e4b5f0b129d36bdcaad5699745e898bb3ad87)) - Amirreza
#### Tests
- (**app**) wait for sheet content to disappear before assertions - ([d4923cb](https://github.com/bzamr/corsax/commit/d4923cb8306b5a5194fb676796dc62eda19962df)) - Amirreza

- - -

## [v0.15.0](https://github.com/bzamr/corsax/compare/857f47a48df2d0e510ca5f510e13bc34732d1d9d..v0.15.0) - 2026-12-15
#### Features
- (**ui**) add compact GPUI desktop shell wired to core backend - ([857f47a](https://github.com/bzamr/corsax/commit/857f47a48df2d0e510ca5f510e13bc34732d1d9d)) - Amirreza
#### Bug Fixes
- (**ci**) install libxkbcommon-x11-dev for GPUI X11 link - ([01820e5](https://github.com/bzamr/corsax/commit/01820e58f4be29f66eb5d2356e681de1716aed04)) - Amirreza

- - -

## [v0.14.1](https://github.com/bzamr/corsax/compare/2f484712fd38fe32b10b74afd6efaafa5406aaa7..v0.14.1) - 2026-12-14
#### Bug Fixes
- (**theme**) align corsax-theme tokens with nsh and gpui-kit - ([2f48471](https://github.com/bzamr/corsax/commit/2f484712fd38fe32b10b74afd6efaafa5406aaa7)) - Amirreza

- - -

## [v0.14.0](https://github.com/bzamr/corsax/compare/8937bd6f80a1edd2640c4c712b982a0271198b97..v0.14.0) - 2026-12-14
#### Features
- (**theme**) add corsax-theme semantic tokens and ThemeRegistry - ([5dc41dd](https://github.com/bzamr/corsax/commit/5dc41ddf04b50ad23077098580f8fac9d665d9fc)) - Amirreza
#### Refactoring
- (**cli**) split corsax-cli main into focused submodules - ([66d4de7](https://github.com/bzamr/corsax/commit/66d4de7080173d1b9bd96b3acf2abf4aea1dcf7b)) - Amirreza
- (**core**) split orchestrator module and move serde to dev-dependencies - ([b2da2e7](https://github.com/bzamr/corsax/commit/b2da2e76e19e76a83bc2ecd51016faa660b54873)) - Amirreza
- (**dns**) split diagnostics module and drop unused tun-rs default features - ([8937bd6](https://github.com/bzamr/corsax/commit/8937bd6f80a1edd2640c4c712b982a0271198b97)) - Amirreza
- (**net**) split tun and netd modules and clean up Cargo metadata - ([07e16f0](https://github.com/bzamr/corsax/commit/07e16f0a57e0f9adba605c4698c650f437bb8840)) - Amirreza
- (**netd**) split backend and daemon into cohesive submodules - ([48d07e3](https://github.com/bzamr/corsax/commit/48d07e3d7d68aa46b352f978122b066af12fe777)) - Amirreza

- - -

## [v0.13.0](https://github.com/bzamr/corsax/compare/029d9b9954cf192507824891cc5d9972e51845bd..v0.13.0) - 2026-12-13
#### Features
- (**core**) harden multi-hop chaining, reverse rollback, and protect-socket hook - ([cd27d68](https://github.com/bzamr/corsax/commit/cd27d681e633b666c4cb8682fe7c3371c11f1719)) - Amirreza
#### Documentation
- update AGENTS.md to reflect current workspace architecture - ([029d9b9](https://github.com/bzamr/corsax/commit/029d9b9954cf192507824891cc5d9972e51845bd)) - Amirreza

- - -

## [v0.12.0](https://github.com/bzamr/corsax/compare/ea77ccd88cc1fa16eb2f175cfcd35292446b4630..v0.12.0) - 2026-12-13
#### Features
- (**dns,netd**) add TTL response cache and multi-listener DNS hosting - ([ea77ccd](https://github.com/bzamr/corsax/commit/ea77ccd88cc1fa16eb2f175cfcd35292446b4630)) - Amirreza

- - -

## [v0.11.0](https://github.com/bzamr/corsax/compare/0db40998d17a8a24437cd9499f24b6ba8f87f859..v0.11.0) - 2026-12-12
#### Features
- (**dns,cli**) add exit-IP and DNS leak diagnostics and CLI SetDns wiring - ([0db4099](https://github.com/bzamr/corsax/commit/0db40998d17a8a24437cd9499f24b6ba8f87f859)) - Amirreza

- - -

## [v0.10.0](https://github.com/bzamr/corsax/compare/dfec2da93662256ef7d9a90eab4089060dcc322a..v0.10.0) - 2026-12-12
#### Features
- (**netd**) host always-on corsax-dns server with hot-swappable upstreams - ([dfec2da](https://github.com/bzamr/corsax/commit/dfec2da93662256ef7d9a90eab4089060dcc322a)) - Amirreza

- - -

## [v0.9.0](https://github.com/bzamr/corsax/compare/481245cc6924c82926af205fd5f0bf5a9234ed1e..v0.9.0) - 2026-12-12
#### Features
- (**dns**) add cross-platform corsax-dns server with hot-swappable upstreams - ([481245c](https://github.com/bzamr/corsax/commit/481245cc6924c82926af205fd5f0bf5a9234ed1e)) - Amirreza

- - -

## [v0.8.0](https://github.com/bzamr/corsax/compare/fd096572426c9f3febdccb2d5a4d212427789a0a..v0.8.0) - 2026-12-12
#### Features
- (**cli**) wire Linux TUN mode and corsax-netd IPC into corsax-cli up - ([fd09657](https://github.com/bzamr/corsax/commit/fd096572426c9f3febdccb2d5a4d212427789a0a)) - Amirreza

- - -

## [v0.7.0](https://github.com/bzamr/corsax/compare/5483f0cadf33fb38257a57d432231d18285bd3b3..v0.7.0) - 2026-12-12
#### Features
- (**netd**) add Linux privileged TUN helper and Unix-socket IPC - ([5483f0c](https://github.com/bzamr/corsax/commit/5483f0cadf33fb38257a57d432231d18285bd3b3)) - Amirreza

- - -

## [v0.6.0](https://github.com/bzamr/corsax/compare/cc595928b64baeffce06a35cecf7ff5e276469d4..v0.6.0) - 2026-12-12
#### Features
- (**net**) add userspace smoltcp and tun-rs TUN forwarder - ([cc59592](https://github.com/bzamr/corsax/commit/cc595928b64baeffce06a35cecf7ff5e276469d4)) - Amirreza

- - -

## [v0.5.0](https://github.com/bzamr/corsax/compare/38831cccac963f53587d073eb5bd7a50762232d6..v0.5.0) - 2026-12-11
#### Features
- (**cli**) wire corsax-net proxy, speedometer, and per-hop configs into corsax-cli up - ([0c258bb](https://github.com/bzamr/corsax/commit/0c258bb738e22ee4cca86a0487663b45c3ca71b7)) - Amirreza
- (**net**) add corsax-net userspace proxy and speedometer - ([38831cc](https://github.com/bzamr/corsax/commit/38831cccac963f53587d073eb5bd7a50762232d6)) - Amirreza

- - -

## [v0.4.0](https://github.com/bzamr/corsax/compare/673c8ccbb4bc1ccaababde5ca4d3f519c031c452..v0.4.0) - 2026-12-11
#### Features
- (**cli**) add corsax-cli keygen, pack, verify, and up commands - ([673c8cc](https://github.com/bzamr/corsax/commit/673c8ccbb4bc1ccaababde5ca4d3f519c031c452)) - Amirreza

- - -

## [v0.3.0](https://github.com/bzamr/corsax/compare/e06a0bf27c49b36a40dba3847c9b46adeff2857d..v0.3.0) - 2026-12-11
#### Features
- (**core**) add corsax-core trust store, event bus, and chain orchestrator - ([e06a0bf](https://github.com/bzamr/corsax/commit/e06a0bf27c49b36a40dba3847c9b46adeff2857d)) - Amirreza

- - -

## [v0.2.0](https://github.com/bzamr/corsax/compare/54a51c126cac637f67111cce2be00fdf610feefb..v0.2.0) - 2026-12-11
#### Features
- (**plugin-sdk**) add versioned .cxp wire protocol and ADR-001 - ([54a51c1](https://github.com/bzamr/corsax/commit/54a51c126cac637f67111cce2be00fdf610feefb)) - Amirreza

- - -

## [v0.1.0](https://github.com/bzamr/corsax/compare/9b65780eecf7d2cd20220c481182b5435981b5fd..v0.1.0) - 2026-12-10
#### Features
- (**domain**) add DNS and local proxy configuration models - ([4d096a2](https://github.com/bzamr/corsax/commit/4d096a23a6400dd2c269c90987547cb3f0186f64)) - Amirreza
- (**domain**) add corsax-domain pure domain models - ([92b1849](https://github.com/bzamr/corsax/commit/92b1849cf0f01cb6d8306019025c8f3313f36186)) - Amirreza
#### Bug Fixes
- (**ci**) install the official Linux requirements (libgtk-4-dev, clang) - ([261ac09](https://github.com/bzamr/corsax/commit/261ac09d89db154dd2137896629a4445e971d0ce)) - Amirreza
- (**ci**) drop cog 7-only 'pre' key so cog 6.5.0 used by CI can parse cog.toml - ([b2c31b5](https://github.com/bzamr/corsax/commit/b2c31b502a1bff20fefb604d7696d4a932d3e6ef)) - Amirreza
#### Documentation
- (**agent**) add AGENTS.md defining microkernel architecture, skills, and workflow rules - ([dbdb29b](https://github.com/bzamr/corsax/commit/dbdb29bc41a8ac28300efb2b38732bfe666a7f67)) - Amirreza
- require a separate branch per change - ([c7d50c1](https://github.com/bzamr/corsax/commit/c7d50c1b5387a48b39fc6a9bc9a663037e208f77)) - Amirreza
#### Continuous Integration
- (**release**) automate changelog, tagging, and linux binary releases on main - ([6b7f5de](https://github.com/bzamr/corsax/commit/6b7f5def41c9091b74619a15f16711259dc66a3b)) - Amirreza
- (**release**) add cocogitto versioning, changelog, and gh cli release workflow - ([f490e51](https://github.com/bzamr/corsax/commit/f490e51238f2789d1b32504a77eacec891a24b67)) - Amirreza
#### Refactoring
- (**domain**) mark public enums non_exhaustive and enable IPv6 default - ([396e4c6](https://github.com/bzamr/corsax/commit/396e4c662728df3640e633f4613353498ea77030)) - Amirreza
#### Miscellaneous Chores
- (**init**) configure cocogitto versioning, lefthook, and linux ci - ([0505c55](https://github.com/bzamr/corsax/commit/0505c55342424f14fbcd391ad31a47b16a09775f)) - Amirreza
- add `Apache License 2.0` - ([3a35caa](https://github.com/bzamr/corsax/commit/3a35caa34868734dcbda9d65c2c65c972eeec3ac)) - Amirreza
- initial commit - ([9b65780](https://github.com/bzamr/corsax/commit/9b65780eecf7d2cd20220c481182b5435981b5fd)) - Amirreza

- - -

Changelog generated by [cocogitto](https://github.com/cocogitto/cocogitto).