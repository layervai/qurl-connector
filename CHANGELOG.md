# Changelog

## [0.15.0](https://github.com/layervai/qurl-connector/compare/v0.14.16...v0.15.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* **share:** LocalHTTPRoute is no longer comparable (map field); compare routes with the new Equal method on LocalHTTPRoute and GroupRoute.
* use CRID for Connector identity and continuity ([#81](https://github.com/layervai/qurl-connector/issues/81))
* remove obsolete connector paths ([#72](https://github.com/layervai/qurl-connector/issues/72))
* **frpc:** a revoked route no longer exits the process.
* **frpc:** startSharedService no longer rejects configs with more than one route. Callers that relied on the one-resource guarantee must not assume a single ResourceRunner per process.
* **share:** NativeRuntimeConfig and NativeRuntime no longer expose SessionOptions. No separate session-only option channel remains. Configure credential-free UDPOptions for registered-session operations; these retained options also apply to native lifecycle, discovery, assignment refresh, and the account-credential-authenticated device-authorization recovery client.
* publish CRID lifecycle runtime module

### Features

* **agent:** accept supervised Windows wrapping-key pipes ([#162](https://github.com/layervai/qurl-connector/issues/162)) ([4576e91](https://github.com/layervai/qurl-connector/commit/4576e9182679c2b086612de8b4f79013f78b2b31))
* **agent:** relay registered session operations ([#39](https://github.com/layervai/qurl-connector/issues/39)) ([fe8436d](https://github.com/layervai/qurl-connector/commit/fe8436d6c9a00a5530f5ee2fe10ca75af986e6f2))
* **agent:** seal native agent state to the local TPM ([#110](https://github.com/layervai/qurl-connector/issues/110)) ([0445261](https://github.com/layervai/qurl-connector/commit/04452618d47965bd0fd5625c13aca8abb7382b2c))
* authenticate managed Connector tunnels with ML-DSA ([#173](https://github.com/layervai/qurl-connector/issues/173)) ([1163591](https://github.com/layervai/qurl-connector/commit/1163591419f38a229298612a86e04b7f67a37da0))
* authorize new Linux paths on the live tunnel session ([#177](https://github.com/layervai/qurl-connector/issues/177)) ([5cf127f](https://github.com/layervai/qurl-connector/commit/5cf127fbaa868ecdf5f7351c0a85fefaa21b61d7))
* **frpc:** serve every configured resource from one Connector process ([#54](https://github.com/layervai/qurl-connector/issues/54)) ([33b89f8](https://github.com/layervai/qurl-connector/commit/33b89f86435374f338a8df48f03f8fe5a2c0d79e))
* negotiate MPTCP automatically and join authorized paths on Linux ([#179](https://github.com/layervai/qurl-connector/issues/179)) ([c0419ae](https://github.com/layervai/qurl-connector/commit/c0419ae676c0d712d5c7349b86ba1a78fa84a1b5))
* publish CRID lifecycle runtime module ([7cd7455](https://github.com/layervai/qurl-connector/commit/7cd7455763b7b6e4d4ed1098d17cd803b192b98a))
* **service:** manage per-user jobs on Windows ([#19](https://github.com/layervai/qurl-connector/issues/19)) ([8856bd4](https://github.com/layervai/qurl-connector/commit/8856bd4b43079bdd1fb20b31e59c9cc152dbf80a))
* **share:** add runtime request headers to group routes ([#85](https://github.com/layervai/qurl-connector/issues/85)) ([e836f74](https://github.com/layervai/qurl-connector/commit/e836f746daf9b6af77b1e6d6d4bea197975b788c))
* **share:** prepare verified Windows private file origins ([#106](https://github.com/layervai/qurl-connector/issues/106)) ([c5dfe04](https://github.com/layervai/qurl-connector/commit/c5dfe0475f0f7595fcee7959cc998f27461c8890))
* **share:** session group runtime serving many routes on one admission ([#55](https://github.com/layervai/qurl-connector/issues/55)) ([f80e729](https://github.com/layervai/qurl-connector/commit/f80e7296f581159577ab9df151af5642d7116be6))
* **share:** support private Unix HTTP origins ([#101](https://github.com/layervai/qurl-connector/issues/101)) ([6807403](https://github.com/layervai/qurl-connector/commit/6807403b99f933ac6a1fb6385bfb5af88946b31f))
* support native recovery and Linux user daemon ([#26](https://github.com/layervai/qurl-connector/issues/26)) ([7af80c9](https://github.com/layervai/qurl-connector/commit/7af80c9e8b1275636a4363dd342232a7ec01b07f))
* support verified HTTPS Connector origins ([#167](https://github.com/layervai/qurl-connector/issues/167)) ([84b8248](https://github.com/layervai/qurl-connector/commit/84b82488c53bd47c3448423889a94c8d32fef9a6))
* use CRID for Connector identity and continuity ([#81](https://github.com/layervai/qurl-connector/issues/81)) ([20a9253](https://github.com/layervai/qurl-connector/commit/20a9253dfda2e16e9270d14da7b7357d82459c83))
* use isolated Linux sockets for automatic zonal diversity ([#181](https://github.com/layervai/qurl-connector/issues/181)) ([7d0411a](https://github.com/layervai/qurl-connector/commit/7d0411ad8f461e9d69dfcb5170329b29a19586be))
* verify ML-DSA certificates in Connector builds ([#169](https://github.com/layervai/qurl-connector/issues/169)) ([80d7555](https://github.com/layervai/qurl-connector/commit/80d7555ee6212855c9ea6f1249c2bb1374004693))


### Bug Fixes

* **agent:** enforce exact enrollment key kind before registration ([#138](https://github.com/layervai/qurl-connector/issues/138)) ([ec85a2a](https://github.com/layervai/qurl-connector/commit/ec85a2ad996adc4d289d3760ecaff7e2c320eb2b))
* **agent:** support secure native state on Windows ([#28](https://github.com/layervai/qurl-connector/issues/28)) ([c74e539](https://github.com/layervai/qurl-connector/commit/c74e539fa49037048051dad5a8363daf2c0a8fcc))
* bind Connector to the verified qurl-go v0.32.0 release ([#171](https://github.com/layervai/qurl-connector/issues/171)) ([53b9632](https://github.com/layervai/qurl-connector/commit/53b96322e05d58864944ad0d631a7f921275d319))
* build with patched Go certificate verification ([#131](https://github.com/layervai/qurl-connector/issues/131)) ([c014a02](https://github.com/layervai/qurl-connector/commit/c014a02b3e9c7a957c92035c187470fa8df0c9a7))
* **ci:** enroll one private gateway for the reviewed owner routes ([#94](https://github.com/layervai/qurl-connector/issues/94)) ([4e6f29f](https://github.com/layervai/qurl-connector/commit/4e6f29f6d16a675e353e32bf0fabf56cf5887f78))
* **ci:** revert deployment-specific private gateway enrollment ([#96](https://github.com/layervai/qurl-connector/issues/96)) ([ad7c1a7](https://github.com/layervai/qurl-connector/commit/ad7c1a710c0a1f979a0d902b8299460b7fccf7d9))
* **config:** reject unsupported HTTPS origins during setup ([#145](https://github.com/layervai/qurl-connector/issues/145)) ([73dd58b](https://github.com/layervai/qurl-connector/commit/73dd58be7ef1e72a2d75da1af229bf9d489107df))
* **deps:** raise the Go floor to 1.26.9 and bump golang.org/x/net to v0.60.0 ([#119](https://github.com/layervai/qurl-connector/issues/119)) ([88bd86d](https://github.com/layervai/qurl-connector/commit/88bd86daf8cf325863adf972f70d10bb139b24c8))
* **deps:** use frp p256 fallback keys ([#165](https://github.com/layervai/qurl-connector/issues/165)) ([3bbcd27](https://github.com/layervai/qurl-connector/commit/3bbcd27478943b7b4a0d9df6dffe5535b53f52c2))
* **frpc:** keep retired routes out of re-admission and probe liveness at the fallback ([#59](https://github.com/layervai/qurl-connector/issues/59)) ([9ae3422](https://github.com/layervai/qurl-connector/commit/9ae3422052711acc8576fe2c99ca8ab77b1db22b))
* **frpc:** own the retirement ledger in the runtime, not the ready block ([#62](https://github.com/layervai/qurl-connector/issues/62)) ([9d4bf32](https://github.com/layervai/qurl-connector/commit/9d4bf32910075d1d251fdbc5b829926d8fe55bc7))
* **frpc:** serve all routes on one Connector session ([#56](https://github.com/layervai/qurl-connector/issues/56)) ([221434c](https://github.com/layervai/qurl-connector/commit/221434c032d4a0489bb905a8091801796dd26743))
* let managed tunnels bound stale control recovery per factory ([#175](https://github.com/layervai/qurl-connector/issues/175)) ([7c133fa](https://github.com/layervai/qurl-connector/commit/7c133fa07d152b10c576e02eadc1ff53c2ac22f2))
* pause terminal standalone Connector startup refusals ([#140](https://github.com/layervai/qurl-connector/issues/140)) ([f7ec00e](https://github.com/layervai/qurl-connector/commit/f7ec00e43e76e5139edcb32d37630df35ef925cc))
* recover native lifecycle transients ([#24](https://github.com/layervai/qurl-connector/issues/24)) ([6775522](https://github.com/layervai/qurl-connector/commit/6775522e1a38fe49cd9bcafe8f1c265963862e12))
* resume terminal session retirement ([#37](https://github.com/layervai/qurl-connector/issues/37)) ([df1e388](https://github.com/layervai/qurl-connector/commit/df1e388419b14c412d69469c47b2c4e696b5c1b1))
* **service:** explain unsafe Windows log recovery ([#20](https://github.com/layervai/qurl-connector/issues/20)) ([02a32c6](https://github.com/layervai/qurl-connector/commit/02a32c65596b832e8d3fe64feb7ec4bdbe7ed7f8))
* **service:** settle rapid launchd label reuse ([#41](https://github.com/layervai/qurl-connector/issues/41)) ([9fcd76c](https://github.com/layervai/qurl-connector/commit/9fcd76c5fa59a9bfdfee9563b34a02a9f68f6b16))
* **service:** tolerate cold Windows task scheduler ([#30](https://github.com/layervai/qurl-connector/issues/30)) ([17a2464](https://github.com/layervai/qurl-connector/commit/17a24643169e5c18ed5590209c9a8cadd62c1159))
* **service:** wait for stopping launchd jobs before retrying bootstrap ([#92](https://github.com/layervai/qurl-connector/issues/92)) ([3b64d45](https://github.com/layervai/qurl-connector/commit/3b64d456cda5eab6a65a9d396f692169c23a8005))
* **share:** age refused proxies out of the ceiling; measure the lead from the second route ([#69](https://github.com/layervai/qurl-connector/issues/69)) ([a6423c0](https://github.com/layervai/qurl-connector/commit/a6423c086589ed0c3d201ee7204e676761761200))
* **share:** bind CRID resource into native knock ([#7](https://github.com/layervai/qurl-connector/issues/7)) ([2ad86da](https://github.com/layervai/qurl-connector/commit/2ad86dafb95a7c3c7f50753b1b79eb5896a1f3c5))
* **share:** keep registered sessions on native UDP ([#44](https://github.com/layervai/qurl-connector/issues/44)) ([e99252b](https://github.com/layervai/qurl-connector/commit/e99252bbcb74a5cde88e17cef42429d8858f9d75))
* **share:** learn rotation lead from added route batches ([#98](https://github.com/layervai/qurl-connector/issues/98)) ([9bf80ef](https://github.com/layervai/qurl-connector/commit/9bf80efa95ffd68a904686aa84b9553bb86cee73))
* **share:** persist native session operations ([#18](https://github.com/layervai/qurl-connector/issues/18)) ([6baecad](https://github.com/layervai/qurl-connector/commit/6baecad67bf3f7d5ae7c8256f1cd7b689498d98a))
* **share:** preserve active streams during publisher rotation ([#149](https://github.com/layervai/qurl-connector/issues/149)) ([f37503c](https://github.com/layervai/qurl-connector/commit/f37503c044a909c31c28463723a41c91b41e543f))
* **share:** preserve successful refresh handoff ([#14](https://github.com/layervai/qurl-connector/issues/14)) ([74bebfc](https://github.com/layervai/qurl-connector/commit/74bebfcd0816b70627fff359d41e9e1734c256e8))
* **share:** re-fence native session recovery to the current endpoint ([#64](https://github.com/layervai/qurl-connector/issues/64)) ([e7d1c80](https://github.com/layervai/qurl-connector/commit/e7d1c8086c3a10126c630481b2f1d4052be9bb6f))
* **share:** recover rejected agent credentials ([#9](https://github.com/layervai/qurl-connector/issues/9)) ([490a717](https://github.com/layervai/qurl-connector/commit/490a7175e045ab15a30fdd7b65c5f3be0c76ac12))
* **share:** renew admission after control connection loss ([#82](https://github.com/layervai/qurl-connector/issues/82)) ([f339b9c](https://github.com/layervai/qurl-connector/commit/f339b9c2ab74b206e5cbe61f4e93a0768ba950c7))
* **share:** report bounded session retry failures ([#22](https://github.com/layervai/qurl-connector/issues/22)) ([9c876a1](https://github.com/layervai/qurl-connector/commit/9c876a1cde65c016a009849e54dcaf2e3afee7b5))
* **share:** resume interrupted device enrollment ([#86](https://github.com/layervai/qurl-connector/issues/86)) ([d69cd29](https://github.com/layervai/qurl-connector/commit/d69cd293281fd8b89176571c3b3c8e645611b690))
* **share:** verify tunnel server certificates by default ([#100](https://github.com/layervai/qurl-connector/issues/100)) ([530cdf7](https://github.com/layervai/qurl-connector/commit/530cdf70bb1f47f55182c1c491998d7afcde325f))
* **share:** window NewProxy registration; lead follows measured rate ([#67](https://github.com/layervai/qurl-connector/issues/67)) ([a1ee171](https://github.com/layervai/qurl-connector/commit/a1ee171876bcd861e335b13c08ea5e9da25c76c8))
* use Go 1.26.11 for Connector builds ([#155](https://github.com/layervai/qurl-connector/issues/155)) ([06dee41](https://github.com/layervai/qurl-connector/commit/06dee41a1c0d7a31fff31f5c57ed76031c0895ad))


### Build System

* **deps:** repin the FRP fork to v1.0.0 ([#5](https://github.com/layervai/qurl-connector/issues/5)) ([e3ba0c0](https://github.com/layervai/qurl-connector/commit/e3ba0c07e3a8c07c8d31c087619197699744cc02))


### Continuous Integration

* accept the generated release pull request scope ([#141](https://github.com/layervai/qurl-connector/issues/141)) ([c62264d](https://github.com/layervai/qurl-connector/commit/c62264d877e826728785ebe5785f64e7283ea690))
* adopt verified age-check workflows v0.15.0 ([#142](https://github.com/layervai/qurl-connector/issues/142)) ([1aadfce](https://github.com/layervai/qurl-connector/commit/1aadfce8ab9eb6aba0ebf7d10957edf08c52688a))
* align public repository controls ([#6](https://github.com/layervai/qurl-connector/issues/6)) ([df6cbd3](https://github.com/layervai/qurl-connector/commit/df6cbd3ab87af40391d1b7ad83aed61fdce15f50))
* **claude:** allowlist host and userinfo in the Claude origin check ([#117](https://github.com/layervai/qurl-connector/issues/117)) ([5f8f836](https://github.com/layervai/qurl-connector/commit/5f8f8361743da2d6b1557bde2fe433072f6a8fe9))
* correct the comments on the Claude origin check ([#118](https://github.com/layervai/qurl-connector/issues/118)) ([72164aa](https://github.com/layervai/qurl-connector/commit/72164aa92ed16e9d9f2fed829104f1dee8fec080))
* **deps:** bump age-check-actions reusable to v0.13.0 ([#49](https://github.com/layervai/qurl-connector/issues/49)) ([785c3fd](https://github.com/layervai/qurl-connector/commit/785c3fd5778ed265591bbe2b5bc3372f321695aa))
* **deps:** bump remaining ops-routines-workflows shims to v0.13.0 ([#52](https://github.com/layervai/qurl-connector/issues/52)) ([8595dfe](https://github.com/layervai/qurl-connector/commit/8595dfe7fa0e6045e1b887487ac0049ea60d997f))
* **deps:** exempt provenance-verified first-party modules from age check ([b7e78ae](https://github.com/layervai/qurl-connector/commit/b7e78ae730cb2fcb996c936f1687a99cd2ed2544))
* document the Claude review model and effort setting ([#116](https://github.com/layervai/qurl-connector/issues/116)) ([6537d3e](https://github.com/layervai/qurl-connector/commit/6537d3ebc5c15690774bd0ec8b5cea9b552e6a58))
* drop Task from the review, keep code search ([#17](https://github.com/layervai/qurl-connector/issues/17)) ([0f61a86](https://github.com/layervai/qurl-connector/commit/0f61a8649c59dd3919b765bff7670450bc568b58))
* enable code search and delegation in the PR review ([#15](https://github.com/layervai/qurl-connector/issues/15)) ([168dca5](https://github.com/layervai/qurl-connector/commit/168dca53cf8b4fdcc07d86679b15f977d82de9e6))
* move Claude PR review to Opus 5 ([#12](https://github.com/layervai/qurl-connector/issues/12)) ([05b9f86](https://github.com/layervai/qurl-connector/commit/05b9f8651836ad7fa5e4e800e5c7723f81567ff4))
* rerun age checks when bypass labels change ([#144](https://github.com/layervai/qurl-connector/issues/144)) ([1334570](https://github.com/layervai/qurl-connector/commit/1334570a957871c6c115bb099eb3a8392903095d))
* restore fixed-slot enrollment recovery ([#71](https://github.com/layervai/qurl-connector/issues/71)) ([48e0fa8](https://github.com/layervai/qurl-connector/commit/48e0fa8969f361a6d52cd7b4c9190a18c0cd941c))
* run Claude review on Opus 5.5 at medium effort ([#114](https://github.com/layervai/qurl-connector/issues/114)) ([cbb9561](https://github.com/layervai/qurl-connector/commit/cbb9561c68ff342aeed6e05e61bbac60b04faaaa))


### Code Refactoring

* remove obsolete connector paths ([#72](https://github.com/layervai/qurl-connector/issues/72)) ([81a710b](https://github.com/layervai/qurl-connector/commit/81a710b5116a042933642549cf88a8d69eec6311))

## [0.14.16](https://github.com/layervai/qurl-connector/compare/v0.14.15...v0.14.16) (2026-12-26)


### Features

* use isolated Linux sockets for automatic zonal diversity ([#181](https://github.com/layervai/qurl-connector/issues/181)) ([7d0411a](https://github.com/layervai/qurl-connector/commit/7d0411ad8f461e9d69dfcb5170329b29a19586be))

## [0.14.15](https://github.com/layervai/qurl-connector/compare/v0.14.14...v0.14.15) (2026-12-26)


### Features

* negotiate MPTCP automatically and join authorized paths on Linux ([#179](https://github.com/layervai/qurl-connector/issues/179)) ([c0419ae](https://github.com/layervai/qurl-connector/commit/c0419ae676c0d712d5c7349b86ba1a78fa84a1b5))

## [0.14.14](https://github.com/layervai/qurl-connector/compare/v0.14.13...v0.14.14) (2026-12-25)


### Features

* authorize new Linux paths on the live tunnel session ([#177](https://github.com/layervai/qurl-connector/issues/177)) ([5cf127f](https://github.com/layervai/qurl-connector/commit/5cf127fbaa868ecdf5f7351c0a85fefaa21b61d7))

## [0.14.13](https://github.com/layervai/qurl-connector/compare/v0.14.12...v0.14.13) (2026-12-18)


### Bug Fixes

* let managed tunnels bound stale control recovery per factory ([#175](https://github.com/layervai/qurl-connector/issues/175)) ([7c133fa](https://github.com/layervai/qurl-connector/commit/7c133fa07d152b10c576e02eadc1ff53c2ac22f2))

## [0.14.12](https://github.com/layervai/qurl-connector/compare/v0.14.11...v0.14.12) (2026-12-18)


### Features

* authenticate managed Connector tunnels with ML-DSA ([#173](https://github.com/layervai/qurl-connector/issues/173)) ([1163591](https://github.com/layervai/qurl-connector/commit/1163591419f38a229298612a86e04b7f67a37da0))

## [0.14.11](https://github.com/layervai/qurl-connector/compare/v0.14.10...v0.14.11) (2026-12-15)


### Bug Fixes

* bind Connector to the verified qurl-go v0.32.0 release ([#171](https://github.com/layervai/qurl-connector/issues/171)) ([53b9632](https://github.com/layervai/qurl-connector/commit/53b96322e05d58864944ad0d631a7f921275d319))

## [0.14.10](https://github.com/layervai/qurl-connector/compare/v0.14.9...v0.14.10) (2026-12-14)


### Features

* verify ML-DSA certificates in Connector builds ([#169](https://github.com/layervai/qurl-connector/issues/169)) ([80d7555](https://github.com/layervai/qurl-connector/commit/80d7555ee6212855c9ea6f1249c2bb1374004693))

## [0.14.9](https://github.com/layervai/qurl-connector/compare/v0.14.8...v0.14.9) (2026-12-04)


### Features

* support verified HTTPS Connector origins ([#167](https://github.com/layervai/qurl-connector/issues/167)) ([84b8248](https://github.com/layervai/qurl-connector/commit/84b82488c53bd47c3448423889a94c8d32fef9a6))

HTTPS origins require `type: https` and a certificate that matches the origin
name. For a private CA, use a trusted absolute CA bundle path and restart the
Connector after CA rotation. Upgrade the Connector before changing a route to
HTTPS.

## [0.14.8](https://github.com/layervai/qurl-connector/compare/v0.14.7...v0.14.8) (2026-11-29)


### Bug Fixes

* **deps:** use frp p256 fallback keys ([#165](https://github.com/layervai/qurl-connector/issues/165)) ([3bbcd27](https://github.com/layervai/qurl-connector/commit/3bbcd27478943b7b4a0d9df6dffe5535b53f52c2))

Compatibility: newly generated fallback TLS certificates and SSH host keys use P-256. Peers that require RSA keys cannot use those new fallbacks. Existing stored or explicitly supplied keys stay unchanged. This release publishes module source only; customer binary releases are separate.

## [0.14.7](https://github.com/layervai/qurl-connector/compare/v0.14.6...v0.14.7) (2026-11-23)


### Features

* **agent:** accept supervised Windows wrapping-key pipes ([#162](https://github.com/layervai/qurl-connector/issues/162)) ([4576e91](https://github.com/layervai/qurl-connector/commit/4576e9182679c2b086612de8b4f79013f78b2b31))

## [0.14.6](https://github.com/layervai/qurl-connector/compare/v0.14.5...v0.14.6) (2026-11-14)


### Bug Fixes

* use Go 1.26.11 for Connector builds ([#155](https://github.com/layervai/qurl-connector/issues/155)) ([06dee41](https://github.com/layervai/qurl-connector/commit/06dee41a1c0d7a31fff31f5c57ed76031c0895ad))

## [0.14.5](https://github.com/layervai/qurl-connector/compare/v0.14.4...v0.14.5) (2026-11-05)


### Bug Fixes

* **config:** reject unsupported HTTPS origins during setup ([#145](https://github.com/layervai/qurl-connector/issues/145)) ([73dd58b](https://github.com/layervai/qurl-connector/commit/73dd58be7ef1e72a2d75da1af229bf9d489107df))
* **share:** preserve active streams during publisher rotation ([#149](https://github.com/layervai/qurl-connector/issues/149)) ([f37503c](https://github.com/layervai/qurl-connector/commit/f37503c044a909c31c28463723a41c91b41e543f))


### Continuous Integration

* adopt verified age-check workflows v0.15.0 ([#142](https://github.com/layervai/qurl-connector/issues/142)) ([1aadfce](https://github.com/layervai/qurl-connector/commit/1aadfce8ab9eb6aba0ebf7d10957edf08c52688a))
* rerun age checks when bypass labels change ([#144](https://github.com/layervai/qurl-connector/issues/144)) ([1334570](https://github.com/layervai/qurl-connector/commit/1334570a957871c6c115bb099eb3a8392903095d))

## [0.14.4](https://github.com/layervai/qurl-connector/compare/v0.14.3...v0.14.4) (2026-11-01)


### Bug Fixes

* **agent:** enforce exact enrollment key kind before registration ([#138](https://github.com/layervai/qurl-connector/issues/138)) ([ec85a2a](https://github.com/layervai/qurl-connector/commit/ec85a2ad996adc4d289d3760ecaff7e2c320eb2b))
* pause terminal standalone Connector startup refusals ([#140](https://github.com/layervai/qurl-connector/issues/140)) ([f7ec00e](https://github.com/layervai/qurl-connector/commit/f7ec00e43e76e5139edcb32d37630df35ef925cc))


### Continuous Integration

* accept the generated release pull request scope ([#141](https://github.com/layervai/qurl-connector/issues/141)) ([c62264d](https://github.com/layervai/qurl-connector/commit/c62264d877e826728785ebe5785f64e7283ea690))

## [0.14.3](https://github.com/layervai/qurl-connector/compare/v0.14.2...v0.14.3) (2026-10-21)


### Bug Fixes

* build with patched Go certificate verification ([#131](https://github.com/layervai/qurl-connector/issues/131)) ([c014a02](https://github.com/layervai/qurl-connector/commit/c014a02b3e9c7a957c92035c187470fa8df0c9a7))
* **deps:** raise the Go floor to 1.26.9 and bump golang.org/x/net to v0.60.0 ([#119](https://github.com/layervai/qurl-connector/issues/119)) ([88bd86d](https://github.com/layervai/qurl-connector/commit/88bd86daf8cf325863adf972f70d10bb139b24c8))


### Continuous Integration

* **claude:** allowlist host and userinfo in the Claude origin check ([#117](https://github.com/layervai/qurl-connector/issues/117)) ([5f8f836](https://github.com/layervai/qurl-connector/commit/5f8f8361743da2d6b1557bde2fe433072f6a8fe9))
* correct the comments on the Claude origin check ([#118](https://github.com/layervai/qurl-connector/issues/118)) ([72164aa](https://github.com/layervai/qurl-connector/commit/72164aa92ed16e9d9f2fed829104f1dee8fec080))
* document the Claude review model and effort setting ([#116](https://github.com/layervai/qurl-connector/issues/116)) ([6537d3e](https://github.com/layervai/qurl-connector/commit/6537d3ebc5c15690774bd0ec8b5cea9b552e6a58))
* run Claude review on Opus 5.5 at medium effort ([#114](https://github.com/layervai/qurl-connector/issues/114)) ([cbb9561](https://github.com/layervai/qurl-connector/commit/cbb9561c68ff342aeed6e05e61bbac60b04faaaa))

## [0.14.2](https://github.com/layervai/qurl-connector/compare/v0.14.1...v0.14.2) (2026-09-30)


### Features

* **agent:** seal native agent state to the local TPM ([#110](https://github.com/layervai/qurl-connector/issues/110)) ([0445261](https://github.com/layervai/qurl-connector/commit/04452618d47965bd0fd5625c13aca8abb7382b2c))

## [0.14.1](https://github.com/layervai/qurl-connector/compare/v0.14.0...v0.14.1) (2026-09-26)


### Features

* **share:** prepare verified Windows private file origins ([#106](https://github.com/layervai/qurl-connector/issues/106)) ([c5dfe04](https://github.com/layervai/qurl-connector/commit/c5dfe0475f0f7595fcee7959cc998f27461c8890))
* **share:** support private Unix HTTP origins ([#101](https://github.com/layervai/qurl-connector/issues/101)) ([6807403](https://github.com/layervai/qurl-connector/commit/6807403b99f933ac6a1fb6385bfb5af88946b31f))


### Bug Fixes

* **share:** learn rotation lead from added route batches ([#98](https://github.com/layervai/qurl-connector/issues/98)) ([9bf80ef](https://github.com/layervai/qurl-connector/commit/9bf80efa95ffd68a904686aa84b9553bb86cee73))
* **share:** verify tunnel server certificates by default ([#100](https://github.com/layervai/qurl-connector/issues/100)) ([530cdf7](https://github.com/layervai/qurl-connector/commit/530cdf70bb1f47f55182c1c491998d7afcde325f))

## [0.14.0](https://github.com/layervai/qurl-connector/compare/v0.13.2...v0.14.0) (2026-09-16)


### ⚠ BREAKING CHANGES

* **share:** LocalHTTPRoute is no longer comparable (map field); compare routes with the new Equal method on LocalHTTPRoute and GroupRoute.

### Features

* **share:** add runtime request headers to group routes ([#85](https://github.com/layervai/qurl-connector/issues/85)) ([e836f74](https://github.com/layervai/qurl-connector/commit/e836f746daf9b6af77b1e6d6d4bea197975b788c))


### Bug Fixes

* **ci:** enroll one private gateway for the reviewed owner routes ([#94](https://github.com/layervai/qurl-connector/issues/94)) ([4e6f29f](https://github.com/layervai/qurl-connector/commit/4e6f29f6d16a675e353e32bf0fabf56cf5887f78))
* **ci:** revert deployment-specific private gateway enrollment ([#96](https://github.com/layervai/qurl-connector/issues/96)) ([ad7c1a7](https://github.com/layervai/qurl-connector/commit/ad7c1a710c0a1f979a0d902b8299460b7fccf7d9))

## [0.13.2](https://github.com/layervai/qurl-connector/compare/v0.13.1...v0.13.2) (2026-09-15)


### Bug Fixes

* **service:** wait for stopping launchd jobs before retrying bootstrap ([#92](https://github.com/layervai/qurl-connector/issues/92)) ([3b64d45](https://github.com/layervai/qurl-connector/commit/3b64d456cda5eab6a65a9d396f692169c23a8005))

## [0.13.1](https://github.com/layervai/qurl-connector/compare/v0.13.0...v0.13.1) (2026-09-11)


### Bug Fixes

* **share:** resume interrupted device enrollment ([#86](https://github.com/layervai/qurl-connector/issues/86)) ([d69cd29](https://github.com/layervai/qurl-connector/commit/d69cd293281fd8b89176571c3b3c8e645611b690))

## [0.13.0](https://github.com/layervai/qurl-connector/compare/v0.12.0...v0.13.0) (2026-09-07)


### ⚠ BREAKING CHANGES

* use CRID for Connector identity and continuity ([#81](https://github.com/layervai/qurl-connector/issues/81))

  Config uses `crid` and removal uses `--crid`. Public-key resource locators
  and the old native protocol are rejected. The public key remains runtime
  verification data and is omitted from list JSON. Audit JSON uses
  `resource_public_key` in place of `resource_id`. All route IDs must meet
  the slug format, including pinned routes.

  Identity cache version 3 requires the exact issued CRID and verifies its
  public-key binding. Cache version 2 is not converted. Finish unresolved
  operations with the previous binary before upgrading; preserve enrollment
  and pending request state. Obtain the issued CRID from the resource API;
  do not substitute a public key or derive a replacement locator.

  This is a Go module source release pinned to qurl-go v0.14.0. Installable
  customer binaries are released from qurl-integrations.

### Features

* use CRID for Connector identity and continuity ([#81](https://github.com/layervai/qurl-connector/issues/81)) ([20a9253](https://github.com/layervai/qurl-connector/commit/20a9253dfda2e16e9270d14da7b7357d82459c83))

## [0.12.0](https://github.com/layervai/qurl-connector/compare/v0.11.5...v0.12.0) (2026-09-07)


### ⚠ BREAKING CHANGES

* remove obsolete connector paths ([#72](https://github.com/layervai/qurl-connector/issues/72))

### Bug Fixes

* **share:** renew admission after control connection loss ([#82](https://github.com/layervai/qurl-connector/issues/82)) ([f339b9c](https://github.com/layervai/qurl-connector/commit/f339b9c2ab74b206e5cbe61f4e93a0768ba950c7))


### Continuous Integration

* restore fixed-slot enrollment recovery ([#71](https://github.com/layervai/qurl-connector/issues/71)) ([48e0fa8](https://github.com/layervai/qurl-connector/commit/48e0fa8969f361a6d52cd7b4c9190a18c0cd941c))


### Code Refactoring

* remove obsolete connector paths ([#72](https://github.com/layervai/qurl-connector/issues/72)) ([81a710b](https://github.com/layervai/qurl-connector/commit/81a710b5116a042933642549cf88a8d69eec6311))

## [0.11.5](https://github.com/layervai/qurl-connector/compare/v0.11.4...v0.11.5) (2026-09-03)


### Bug Fixes

* **share:** age refused proxies out of the ceiling; measure the lead from the second route ([#69](https://github.com/layervai/qurl-connector/issues/69)) ([a6423c0](https://github.com/layervai/qurl-connector/commit/a6423c086589ed0c3d201ee7204e676761761200))

## [0.11.4](https://github.com/layervai/qurl-connector/compare/v0.11.3...v0.11.4) (2026-09-03)


### Bug Fixes

* **share:** window NewProxy registration; lead follows measured rate ([#67](https://github.com/layervai/qurl-connector/issues/67)) ([a1ee171](https://github.com/layervai/qurl-connector/commit/a1ee171876bcd861e335b13c08ea5e9da25c76c8))

## [0.11.3](https://github.com/layervai/qurl-connector/compare/v0.11.2...v0.11.3) (2026-09-03)


### Bug Fixes

* **share:** re-fence native session recovery to the current endpoint ([#64](https://github.com/layervai/qurl-connector/issues/64)) ([e7d1c80](https://github.com/layervai/qurl-connector/commit/e7d1c8086c3a10126c630481b2f1d4052be9bb6f))

## [0.11.2](https://github.com/layervai/qurl-connector/compare/v0.11.1...v0.11.2) (2026-09-03)


### Bug Fixes

* **frpc:** own the retirement ledger in the runtime, not the ready block ([#62](https://github.com/layervai/qurl-connector/issues/62)) ([9d4bf32](https://github.com/layervai/qurl-connector/commit/9d4bf32910075d1d251fdbc5b829926d8fe55bc7))

## [0.11.1](https://github.com/layervai/qurl-connector/compare/v0.11.0...v0.11.1) (2026-09-03)


### Bug Fixes

* **frpc:** keep retired routes out of re-admission and probe liveness at the fallback ([#59](https://github.com/layervai/qurl-connector/issues/59)) ([9ae3422](https://github.com/layervai/qurl-connector/commit/9ae3422052711acc8576fe2c99ca8ab77b1db22b))

## [0.11.0](https://github.com/layervai/qurl-connector/compare/v0.10.0...v0.11.0) (2026-09-03)


### ⚠ BREAKING CHANGES

* **frpc:** a revoked route no longer exits the process.

### Bug Fixes

* **frpc:** serve all routes on one Connector session ([#56](https://github.com/layervai/qurl-connector/issues/56)) ([221434c](https://github.com/layervai/qurl-connector/commit/221434c032d4a0489bb905a8091801796dd26743))

## [0.10.0](https://github.com/layervai/qurl-connector/compare/v0.9.0...v0.10.0) (2026-09-03)


### ⚠ BREAKING CHANGES

* **frpc:** startSharedService no longer rejects configs with more than one route. Callers that relied on the one-resource guarantee must not assume a single ResourceRunner per process.

### Features

* **frpc:** serve every configured resource from one Connector process ([#54](https://github.com/layervai/qurl-connector/issues/54)) ([33b89f8](https://github.com/layervai/qurl-connector/commit/33b89f86435374f338a8df48f03f8fe5a2c0d79e))
* **share:** session group runtime serving many routes on one admission ([#55](https://github.com/layervai/qurl-connector/issues/55)) ([f80e729](https://github.com/layervai/qurl-connector/commit/f80e7296f581159577ab9df151af5642d7116be6))


### Continuous Integration

* **deps:** bump age-check-actions reusable to v0.13.0 ([#49](https://github.com/layervai/qurl-connector/issues/49)) ([785c3fd](https://github.com/layervai/qurl-connector/commit/785c3fd5778ed265591bbe2b5bc3372f321695aa))
* **deps:** bump remaining ops-routines-workflows shims to v0.13.0 ([#52](https://github.com/layervai/qurl-connector/issues/52)) ([8595dfe](https://github.com/layervai/qurl-connector/commit/8595dfe7fa0e6045e1b887487ac0049ea60d997f))

## [0.9.0](https://github.com/layervai/qurl-connector/compare/v0.8.13...v0.9.0) (2026-09-01)


### ⚠ BREAKING CHANGES

* **share:** NativeRuntimeConfig and NativeRuntime no longer expose SessionOptions. No separate session-only option channel remains. Configure credential-free UDPOptions for registered-session operations; these retained options also apply to native lifecycle, discovery, assignment refresh, and the account-credential-authenticated device-authorization recovery client.

### Bug Fixes

* **share:** keep registered sessions on native UDP ([#44](https://github.com/layervai/qurl-connector/issues/44)) ([e99252b](https://github.com/layervai/qurl-connector/commit/e99252bbcb74a5cde88e17cef42429d8858f9d75))

## [0.8.13](https://github.com/layervai/qurl-connector/compare/v0.8.12...v0.8.13) (2026-09-01)


### Bug Fixes

* **service:** settle rapid launchd label reuse ([#41](https://github.com/layervai/qurl-connector/issues/41)) ([9fcd76c](https://github.com/layervai/qurl-connector/commit/9fcd76c5fa59a9bfdfee9563b34a02a9f68f6b16))

## [0.8.12](https://github.com/layervai/qurl-connector/compare/v0.8.11...v0.8.12) (2026-09-01)


### Features

* **agent:** relay registered session operations ([#39](https://github.com/layervai/qurl-connector/issues/39)) ([fe8436d](https://github.com/layervai/qurl-connector/commit/fe8436d6c9a00a5530f5ee2fe10ca75af986e6f2))

## [0.8.11](https://github.com/layervai/qurl-connector/compare/v0.8.10...v0.8.11) (2026-09-01)


### Bug Fixes

* resume terminal session retirement ([#37](https://github.com/layervai/qurl-connector/issues/37)) ([df1e388](https://github.com/layervai/qurl-connector/commit/df1e388419b14c412d69469c47b2c4e696b5c1b1))

## [0.8.10](https://github.com/layervai/qurl-connector/compare/v0.8.9...v0.8.10) (2026-08-31)


### Bug Fixes

* **service:** tolerate cold Windows task scheduler ([#30](https://github.com/layervai/qurl-connector/issues/30)) ([17a2464](https://github.com/layervai/qurl-connector/commit/17a24643169e5c18ed5590209c9a8cadd62c1159))

## [0.8.9](https://github.com/layervai/qurl-connector/compare/v0.8.8...v0.8.9) (2026-08-31)


### Bug Fixes

* **agent:** support secure native state on Windows ([#28](https://github.com/layervai/qurl-connector/issues/28)) ([c74e539](https://github.com/layervai/qurl-connector/commit/c74e539fa49037048051dad5a8363daf2c0a8fcc))

## [0.8.8](https://github.com/layervai/qurl-connector/compare/v0.8.7...v0.8.8) (2026-08-31)


### Features

* support native recovery and Linux user daemon ([#26](https://github.com/layervai/qurl-connector/issues/26)) ([7af80c9](https://github.com/layervai/qurl-connector/commit/7af80c9e8b1275636a4363dd342232a7ec01b07f))

## [0.8.7](https://github.com/layervai/qurl-connector/compare/v0.8.6...v0.8.7) (2026-08-30)


### Bug Fixes

* recover native lifecycle transients ([#24](https://github.com/layervai/qurl-connector/issues/24)) ([6775522](https://github.com/layervai/qurl-connector/commit/6775522e1a38fe49cd9bcafe8f1c265963862e12))

## [0.8.6](https://github.com/layervai/qurl-connector/compare/v0.8.5...v0.8.6) (2026-08-29)


### Bug Fixes

* **share:** report bounded session retry failures ([#22](https://github.com/layervai/qurl-connector/issues/22)) ([9c876a1](https://github.com/layervai/qurl-connector/commit/9c876a1cde65c016a009849e54dcaf2e3afee7b5))

## [0.8.5](https://github.com/layervai/qurl-connector/compare/v0.8.4...v0.8.5) (2026-08-29)


### Bug Fixes

* **service:** explain unsafe Windows log recovery ([#20](https://github.com/layervai/qurl-connector/issues/20)) ([02a32c6](https://github.com/layervai/qurl-connector/commit/02a32c65596b832e8d3fe64feb7ec4bdbe7ed7f8))

## [0.8.4](https://github.com/layervai/qurl-connector/compare/v0.8.3...v0.8.4) (2026-08-29)


### Features

* **service:** manage per-user jobs on Windows ([#19](https://github.com/layervai/qurl-connector/issues/19)) ([8856bd4](https://github.com/layervai/qurl-connector/commit/8856bd4b43079bdd1fb20b31e59c9cc152dbf80a))


### Bug Fixes

* **share:** persist native session operations ([#18](https://github.com/layervai/qurl-connector/issues/18)) ([6baecad](https://github.com/layervai/qurl-connector/commit/6baecad67bf3f7d5ae7c8256f1cd7b689498d98a))


### Continuous Integration

* drop Task from the review, keep code search ([#17](https://github.com/layervai/qurl-connector/issues/17)) ([0f61a86](https://github.com/layervai/qurl-connector/commit/0f61a8649c59dd3919b765bff7670450bc568b58))
* enable code search and delegation in the PR review ([#15](https://github.com/layervai/qurl-connector/issues/15)) ([168dca5](https://github.com/layervai/qurl-connector/commit/168dca53cf8b4fdcc07d86679b15f977d82de9e6))

## [0.8.3](https://github.com/layervai/qurl-connector/compare/v0.8.2...v0.8.3) (2026-08-27)


### Bug Fixes

* **share:** preserve successful refresh handoff ([#14](https://github.com/layervai/qurl-connector/issues/14)) ([74bebfc](https://github.com/layervai/qurl-connector/commit/74bebfcd0816b70627fff359d41e9e1734c256e8))


### Continuous Integration

* **deps:** exempt provenance-verified first-party modules from age check ([b7e78ae](https://github.com/layervai/qurl-connector/commit/b7e78ae730cb2fcb996c936f1687a99cd2ed2544))
* move Claude PR review to Opus 5 ([#12](https://github.com/layervai/qurl-connector/issues/12)) ([05b9f86](https://github.com/layervai/qurl-connector/commit/05b9f8651836ad7fa5e4e800e5c7723f81567ff4))

## [0.8.2](https://github.com/layervai/qurl-connector/compare/v0.8.1...v0.8.2) (2026-08-26)


### Bug Fixes

* **share:** recover rejected agent credentials ([#9](https://github.com/layervai/qurl-connector/issues/9)) ([490a717](https://github.com/layervai/qurl-connector/commit/490a7175e045ab15a30fdd7b65c5f3be0c76ac12))

## [0.8.1](https://github.com/layervai/qurl-connector/compare/v0.8.0...v0.8.1) (2026-08-26)


### Bug Fixes

* **share:** bind CRID resource into native knock ([#7](https://github.com/layervai/qurl-connector/issues/7)) ([2ad86da](https://github.com/layervai/qurl-connector/commit/2ad86dafb95a7c3c7f50753b1b79eb5896a1f3c5))

## [0.8.0](https://github.com/layervai/qurl-connector/compare/v0.7.1...v0.8.0) (2026-08-26)


### ⚠ BREAKING CHANGES

* publish CRID lifecycle runtime module

### Features

* publish CRID lifecycle runtime module ([7cd7455](https://github.com/layervai/qurl-connector/commit/7cd7455763b7b6e4d4ed1098d17cd803b192b98a))


### Build System

* **deps:** repin the FRP fork to v1.0.0 ([#5](https://github.com/layervai/qurl-connector/issues/5)) ([e3ba0c0](https://github.com/layervai/qurl-connector/commit/e3ba0c07e3a8c07c8d31c087619197699744cc02))


### Continuous Integration

* align public repository controls ([#6](https://github.com/layervai/qurl-connector/issues/6)) ([df6cbd3](https://github.com/layervai/qurl-connector/commit/df6cbd3ab87af40391d1b7ad83aed61fdce15f50))

## Changelog

The public release history begins with the first release from this repository.
Future entries are maintained by release-please.
