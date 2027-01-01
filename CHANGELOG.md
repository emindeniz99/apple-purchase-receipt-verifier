# Changelog

## [0.14.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.14.0...v0.14.1) (2027-01-01)


### Code Refactoring

* **python:** name the package without __package__ ([e048ed2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e048ed25c59d29850c0bd58c8a4f72c1ee5aa793))


### Build & Dependencies

* **dotnet:** move wasmtime to 51.0.2 ([9b73f51](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9b73f516ee3303aed14c937249fcc1d4d4941d86))
* **java:** move maven-source-plugin to 3.5.0 ([752c990](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/752c990ef47bc18b7e5446c67a200011cb3216b6))
* **java:** move the spring boot smoke to 4.0.11 ([c738dde](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c738dde1f9fe1d9594ad497fdbbdf6858e68fd94))
* **node:** drop the minimatch and tar overrides, move typescript ([9396091](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/93960918f3256eb9dcb5589af2c23fcd8950955b))
* **node:** move jco to 1.44.0 ([3e282e3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3e282e3a7b9af31af88a8e9ce5c2a2dde6f13543))
* **node:** override minimatch and ws past their new advisories ([e785225](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e785225df7f91f3f808517cd1a86c95b9d2429cc))
* **node:** run the workerd smoke on 1.20261223.1 ([40ea842](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/40ea84292be66daeac950a87ddb8b8f8773d5691))
* **php:** move phpstan to 2.4.1 in the lock ([bbd0a4e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bbd0a4e8f7687f1190a989712e36063f13f2f47e))
* **php:** move symfony 7.4.27 and two composer packages in the lock ([8b9e679](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8b9e679d20b22adcbec9f0d81a730e121871955d))
* **python:** move mypy, ruff and platformdirs in uv.lock ([e9a9f54](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e9a9f54943f03afeff580bde6f3c37dacc2c2985))
* **repo:** move the cross linkers and watch what nothing watched ([7e37e29](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7e37e295879d8d935ad4034c45ee4a08a7e40c54))
* **ruby:** move drb, csv, json, rbs and strscan in the locks ([b7f9611](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b7f9611ae3698e3d422e1aa77d6861f95b119180))
* **ruby:** move json, fileutils and uri in the tools lock ([e0a7fe5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e0a7fe5cad4835a100f3553afd2a7331ff8208c8))
* **ruby:** move the lock files to bundler 4.1.4 ([e0b402c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e0b402cfd8d1a18e801331a429ab9be4ee04959e))
* **rust:** drop the patched openssl-sys for release 0.9.119 ([2f66202](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2f662027ad669fd63511b1e9ae26e2a066508646))
* **rust:** move cc, rustc-hash and jobserver in four locks ([c3d3d50](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c3d3d505208811b136cf0f7c84bfd622291177e3))
* **rust:** move the compiler to 1.101.0 ([cd25469](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cd25469c7edaf588aa461caa6e28e3b11d245196))
* **rust:** move the server and test hosts to wasmtime 52.0.1 ([e759e7f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e759e7f9b04379d4510888cbb575fe3b502906e6))
* **swift:** move swift-crypto and swift-asn1 in the resolved files ([94dd93f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/94dd93f9eaf8508d6ee91ce1e583daba43db5fc0))

## [0.14.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.13.1...v0.14.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* **repo:** there is a ninth reason, CERTIFICATE_REVOKED, which verifyReceiptEndpoint answers as status 21003. Code that lists every reason, such as a Swift switch without a default, needs a case for it, and a .NET class that implements IVerifier needs the new members. Node's createConfig throws a TypeError for an option it does not know.

### Features

* **repo:** check certificate revocation offline ([576901d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/576901d469de3059e60c00b8dee3ece56ec2ca46))


### Bug Fixes

* **java:** read a list's repeated extensions in linear time ([c281ee6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c281ee64b252e109c081010155811668af05eb04))
* **node:** refuse an option createConfig does not know ([3ba181a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3ba181a1ff1819a810ce82314b75f5228dc2fb08))

## [0.13.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.13.0...v0.13.1) (2026-12-22)


### Bug Fixes

* **ci:** read at most ten docker hub tag pages in image-age-check ([7ed8cb4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7ed8cb4aef761657c14d874bb2405fc12a4aed3f))
* **java:** give the path builder no maximum path length ([b902d6c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b902d6ce0be8ab95b24851c2f502a70305c38d30))
* **java:** refuse a signer info whose issuer is not a name ([3e38eae](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3e38eaee480893498ba37826808b2d2e55b9caef))
* **java:** return a path of seven under bouncycastle 1.87 too ([8a58e31](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8a58e31699b8441da27cc70ef46c6ab9d68e0245))
* **release:** name the owner for the first rubygems publish ([1d90274](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1d90274e97579607ae3c805374b68b4dd12f4d7a))
* **release:** stop a first gem push that names no owner ([667aed4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/667aed4d8aa2c1b202dddf467e87653a0a55058a))
* **ruby:** let the gemspec load in a checkout without the module ([161270c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/161270cfc62aef3008bf740fd9afa29f21c56f11))
* **rust:** move wasmtime to 50.0.2 for eight rustsec advisories ([ab48968](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ab489681906c284841f65fdf2a4006d614d4a981))
* **rust:** take serde_json 1.0.157 and record the marker-key refusal ([c45a881](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c45a8816ad353fc8238d3e90ccc5e910d583f346))
* **swift:** compile against wasmkit 0.5.0's throwing memory accessors ([9012b2d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9012b2d09e54aa5db402c2b8a44bb1222fec17d7))


### Build & Dependencies

* **deps-dev:** Bump @bytecodealliance/jco in /node ([954f3b0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/954f3b0c5dda42d33f687403a739e797ac4709ab))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([aaf1bdc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aaf1bdc199737fbcee21dd6bacfa2a15f8099a8f))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([4166a77](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4166a77a76e574fc4878261e746821e8aa5c203d))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([c98c8f3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c98c8f35030ba96386bdb3a3b9319339591550a9))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([0bb4e0c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0bb4e0c7ca9de4888d784fbe130214f934268f93))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([7805263](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7805263d0ee5daa387d1b2808772b3fbd961b236))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([0974149](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0974149b9a30384eee42476bff202774117bc082))
* **deps-dev:** Bump endive.version from 1.1.0 to 1.2.0 in /java-wasm ([32bc685](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/32bc685b57f3e467b4ca8c4d977f4d340df5849a))
* **deps-dev:** Bump friendsofphp/php-cs-fixer ([7cb4780](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7cb47805ccb3785dea9874f501f4292d6905ec53))
* **deps-dev:** Bump friendsofphp/php-cs-fixer in /php ([dc461c3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dc461c305d3283747b7587402b0dbaf80222fc99))
* **deps-dev:** Bump org.codehaus.mojo:build-helper-maven-plugin ([3e23dab](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3e23dabf7518579e0326270cb5fb56716f88b365))
* **deps-dev:** Bump org.codehaus.mojo:build-helper-maven-plugin ([14e5968](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/14e59684e34ab9ebe370b1600024369a51764b43))
* **deps-dev:** Bump org.codehaus.mojo:build-helper-maven-plugin ([671ce21](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/671ce21bd8032af5d29e5dfd3edc571fbad31018))
* **deps-dev:** Bump org.codehaus.mojo:build-helper-maven-plugin ([62f2d88](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/62f2d8889670e80a75b7dad276f5654287f0e93d))
* **deps-dev:** Bump org.junit.jupiter:junit-jupiter ([5156978](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5156978d62354956b6b39075cde52dd05b01f946))
* **deps-dev:** Bump org.scala-lang:scala3-library_3 ([e1df471](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e1df47192b6e9796ae78c2c75228e1c36d367ed1))
* **deps-dev:** Bump oxlint ([09dc961](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/09dc961dd1bcfda0c073e4c026cb030b17b4cff3))
* **deps-dev:** Bump oxlint ([4cf946f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4cf946f62bc8513fdcac8cca89e08441a97359d5))
* **deps-dev:** Bump oxlint from 1.90.0 to 1.92.0 in /node ([8418166](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/841816612a6dab862babbbf9141a9b718b25d6da))
* **deps-dev:** Bump phpstan/phpstan ([4e35667](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4e356678281fce25d8a4441fcfe04b3c7909eb27))
* **deps-dev:** Bump phpstan/phpstan from 2.3.3 to 2.3.4 in /php ([a32f628](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a32f6280c06478afc875b039f2f3fe8cb2e1fdd8))
* **deps-dev:** Bump phpstan/phpstan from 2.3.4 to 2.3.5 in /php ([4349d75](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4349d75e94300a46b55c5f97704ea21ea9a920e2))
* **deps-dev:** Bump playwright from 1.64.1 to 1.65.0 in /node ([8257fc2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8257fc2ddba781b6c89a1bfe0416f1994d500756))
* **deps-dev:** Bump the minor-and-patch group ([0a71fd0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0a71fd0b9de48cb7375c747705ecb2131ad737f9))
* **deps-dev:** Bump the minor-and-patch group ([0e8bd6e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0e8bd6e85bb623d8d3b681e7531e9bb994f98466))
* **deps-dev:** Bump the minor-and-patch group ([7a88265](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7a8826509fd65d5dc0974e5527c4d3b1dacf2777))
* **deps-dev:** Bump the minor-and-patch group across 1 directory with 2 updates ([afc7948](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/afc79484147d735c087a7713433a3447ef085f94))
* **deps-dev:** Bump the minor-and-patch group in /node with 3 updates ([1b2275b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1b2275b189a7b7056d5ac929f7d4b900eb3a7033))
* **deps-dev:** Bump the minor-and-patch group in /node with 4 updates ([9734db9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9734db92f0cc7651f36c8a55306e51039a97394e))
* **deps-dev:** Bump the minor-and-patch group in /php with 2 updates ([a8fad49](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a8fad497b0b5a4d7495db079d740197c07e13382))
* **deps-dev:** Bump wrangler ([612bc66](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/612bc66e1df86f538bd384f175a1690c06d3e8ab))
* **deps-dev:** Bump wrangler ([d666ffd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d666ffdfd24746c314965fd94c594ff2726618e5))
* **deps-dev:** Bump wrangler ([2a44ae3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2a44ae3b94b9424d2dda618d667b754a0a1e65fb))
* **deps-dev:** Bump wrangler ([bfb4304](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bfb43047bb197401d9108d6f42c02934390e4c67))
* **deps-dev:** Bump wrangler ([2c4da98](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2c4da98091de74e5bd1657d5b46af64f570c632f))
* **deps-dev:** Bump wrangler ([e48da05](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e48da050671daf015d8f58d12e22af7a5d790d06))
* **deps:** Bump actions/setup-java ([3e50d8d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3e50d8dad2e17866b5b6139a808d2e6c34c95662))
* **deps:** Bump cc from 1.10.0 to 1.11.1 in /rust ([01e6822](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/01e68221c65f94617b0aa07bca08e9dd8b82872b))
* **deps:** Bump cc from 1.10.0 to 1.11.1 in /rust/fuzz ([10d90a3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/10d90a37fe50d4f1e113a877a96d2208425049b0))
* **deps:** Bump cc in /rust in the minor-and-patch group ([aadb933](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aadb93326c186d0270ed22afce8185910d9daf18))
* **deps:** Bump cc in /rust/fuzz in the minor-and-patch group ([f601450](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f60145049e4d46d8b2dc26d0abbc6bfeed527fe3))
* **deps:** Bump cc in /rust/fuzz in the minor-and-patch group ([b881e8b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b881e8bd970ff74bb76b3252d4987c636c5ac0d9))
* **deps:** Bump clap ([829da1b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/829da1b8cbd0c5a2506cf17d6d754e68c8adec2a))
* **deps:** Bump com.fasterxml.jackson.core:jackson-databind ([932cffa](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/932cffabc1ecf4540d50c73c3dbc46ca0f0b7537))
* **deps:** Bump debian from `a72b443` to `8aa5a7b` in /tools/reproduce ([23fda58](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/23fda58c82c65bc94847de06d6082d7395f7bcc0))
* **deps:** Bump debian from `f6b08b0` to `a72b443` in /tools/reproduce ([441f458](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/441f4585ac03b9d76e4ae4f23b31401fa3c92c6c))
* **deps:** Bump distroless/static-debian13 in /rust/server ([6edc4e8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6edc4e8a8e1918777f23788b4fb4b0ce108e72c1))
* **deps:** Bump distroless/static-debian13 in /rust/server ([6414573](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/64145730e0c3808b07505ea16f0beac47a62a16b))
* **deps:** Bump github.com/apple/swift-crypto ([09e76b1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/09e76b12ed6a19c286089b28c481676f2604e2c9))
* **deps:** Bump github.com/apple/swift-crypto from 5.0.3 to 5.1.1 ([0e2bba3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0e2bba307e16cab2b525262936c663dfd66c8507))
* **deps:** Bump github.com/swiftwasm/wasmkit ([76b8ef3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/76b8ef381d6014748eed205a1e82b62704cd332c))
* **deps:** Bump golang.org/x/vuln ([3652748](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/365274815f7e9cb1fcb4e105f9b13175c5171566))
* **deps:** Bump hyper from 1.11.1 to 1.12.0 in /rust/server ([f7aa1bc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f7aa1bc9957cb5c7a8868eca45745f41d86ad0ff))
* **deps:** Bump jiff ([dec04a6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dec04a62bbb85b56f2910439cb2ba7ee195e2fc5))
* **deps:** Bump jiff ([f8acc66](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f8acc66047b6f368aad2d849debad9964257d3ac))
* **deps:** Bump jiff from 0.2.38 to 0.2.39 in /rust ([142f7d1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/142f7d14defb4081b7fcaa401b9581df981d1f5a))
* **deps:** Bump jiff from 0.2.38 to 0.2.39 in /rust/fuzz ([5be6976](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5be6976a9d035f2d152f50975598da84d1ae094b))
* **deps:** Bump jiff from 0.2.43 to 1.0.1 in /rust ([afbccc3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/afbccc3d71f5b43e63b2e3cb4f421a90e0e35782))
* **deps:** Bump jiff from 0.2.43 to 1.0.1 in /rust/fuzz ([7ac60f1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7ac60f1b0a4d2377be2c9082327783741c85369b))
* **deps:** Bump jsonschema from 0.60.2 to 0.61.2 in /rust ([9319eba](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9319ebabba775f26faf562e7a685dacecab80985))
* **deps:** Bump jsonschema from 0.61.2 to 0.62.0 in /rust ([025f2ab](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/025f2ab4f3897d5d3306c985e2ffb7c0268db665))
* **deps:** Bump jsonschema from 0.62.0 to 0.63.1 in /rust ([4f56f14](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4f56f14860698518ad0051a8dbdb75f9a93a4b5a))
* **deps:** Bump jsonschema from 0.64.1 to 0.65.0 in /rust ([ecd78de](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ecd78de344bf8ce5a8a498ba26b978f874201ca1))
* **deps:** Bump minitest in /ruby ([24e5444](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/24e544492ea2b24d1581bb1b833b5dc2c261c31f))
* **deps:** Bump openssl from 0.10.81 to 0.10.82 in /rust ([f937060](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f9370608dc8b51644969e94dfb0bd611fc8a2fe0))
* **deps:** Bump openssl from 0.10.81 to 0.10.82 in /rust/fuzz ([2896401](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/289640107bc73c46a2210e8046d899374d664361))
* **deps:** Bump org.springframework.boot:spring-boot-dependencies ([7d574d6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7d574d6b4d632a13fad3dda47157a3ec39b2afad))
* **deps:** Bump platformdirs from 4.14.0 to 4.14.5 in /python ([c9aecd9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c9aecd98edc9cd1b265a519ff9ed487b4d86fdbd))
* **deps:** Bump platformdirs in /python in the minor-and-patch group ([d3f656a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d3f656a579bb845948e552e185f5ba9da14e1316))
* **deps:** Bump rbs in /ruby/gemfiles/tools ([e6fc622](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e6fc622e1993557c9c2528d4135c39ccbee48c69))
* **deps:** Bump rubocop in /ruby/gemfiles/tools ([d9b0fa6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d9b0fa66b93ccffb63f54cc9f8c666694a2eef78))
* **deps:** Bump rubocop in /ruby/gemfiles/tools ([a2d8cca](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a2d8cca7f4aca1ebbf43f3d8776354df9c991d8b))
* **deps:** Bump rubocop in /ruby/gemfiles/tools ([eaa140e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/eaa140ece5e75e14e7fff3e0299beca88cf930e5))
* **deps:** Bump ruby/setup-ruby ([783f205](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/783f2057b0c7289c8f10b36f5f6271b073832834))
* **deps:** Bump ruby/setup-ruby ([1d06365](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1d063651e6a16f502755a1883f180d2c4041d4c0))
* **deps:** Bump ruff from 0.17.3 to 0.17.4 in /python ([db0ccd3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/db0ccd33641e64613dbac0d9b39466ff43825a89))
* **deps:** Bump ruff in /python in the minor-and-patch group ([f58a3ae](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f58a3ae075d89673d58eea3bb3ec8503509271c5))
* **deps:** Bump rust-toolchain ([cab1d2f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cab1d2f2ad3477dda7cbcbfa33b27704173267ad))
* **deps:** Bump rust-toolchain from 1.99.1 to 1.100.0 in /rust ([1820176](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1820176e0923d45d23c57a118503e4d85931a29c))
* **deps:** Bump steep in /ruby/gemfiles/tools ([8cab469](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8cab469f846c98646081e98e2b5a62c3cce5486f))
* **deps:** Bump System.Text.Json from 10.0.15 to 11.0.0 in /dotnet ([ace6524](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ace65242c808ff8fc3876a68434278e9a7456b8b))
* **deps:** Bump the actions group across 1 directory with 3 updates ([f0b6a1b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f0b6a1b09be719d44ae4014f410f745c1e6ce5a7))
* **deps:** Bump the actions group across 1 directory with 5 updates ([e20a923](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e20a923259a4ee38a5be8537eae7f2ec1b2cbbb1))
* **deps:** Bump the actions group across 1 directory with 6 updates ([1b2de00](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1b2de00e3f1cbf16c91c06f27b9372091edfae1b))
* **deps:** Bump the actions group across 1 directory with 6 updates ([3109468](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3109468d68d322deb7a6d83851b617b6fb1d3bb0))
* **deps:** Bump the actions group across 1 directory with 7 updates ([129edd8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/129edd848138c8f59e26494afa48ca275f2b7406))
* **deps:** Bump the minor-and-patch group across 1 directory with 2 updates ([fc0af96](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fc0af96051359ab8ca5550152e9313a26fbcdbd4))
* **deps:** Bump the minor-and-patch group across 1 directory with 2 updates ([0a3af8c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0a3af8c6e3582dc49526e07098a572ae58806697))
* **deps:** Bump the minor-and-patch group across 1 directory with 2 updates ([21c9da8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/21c9da8239b8f4e2d094dc805d5708f95e9cde27))
* **deps:** Bump the minor-and-patch group in /rust with 2 updates ([7c67b0e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7c67b0ee7567907171ac58391e48b598d12044d9))
* **deps:** Bump the minor-and-patch group in /rust with 2 updates ([0597920](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/059792038f20e31b51a016f9f7b1f086ca95453b))
* **deps:** Bump the minor-and-patch group in /rust with 2 updates ([2f3a45a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2f3a45ade5c122f0a5b9dabe0fe7bba9a92132a5))
* **deps:** Bump the minor-and-patch group in /rust/fuzz with 2 updates ([788983e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/788983ea2c6d8f14b75093e810fb2e4f465c263e))
* **deps:** Bump the minor-and-patch group in /rust/fuzz with 2 updates ([cc337fd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cc337fdd455f2549855701bd3ad5a145fdc1dc0a))
* **deps:** Bump the minor-and-patch group with 1 update ([8f49806](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8f4980699c57537797213e7f8a81e7e95729ccc8))
* **deps:** Bump the minor-and-patch group with 2 updates ([8a4e6fb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8a4e6fb1118b59705c93f6e9aeaa52a1608e495e))
* **deps:** Bump the wasmtime group across 3 directories with 1 update ([e4a0f1c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e4a0f1cf913d4cf9078c8f9bf3ccae6e350bf5fb))
* **deps:** Bump tokio ([7afd4c2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7afd4c297bc9f8a0937917d8f20e7fabd38e3e0a))
* **deps:** Bump wasmtime from 50.0.1 to 51.0.0 in /python ([c518ee3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c518ee3ec80d970ffba4907d3f1f6547f69f36e7))
* **deps:** Bump wat from 1.262.0 to 1.263.0 in /rust/server ([a777fda](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a777fda6ebed61f714d0faf5d1e86e39f1a6268e))
* **docs:** move the go spikes' golang.org/x/sys to v0.51.0 ([3cf9beb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3cf9bebc63156a4bc1c79910df956eeb58749d1e))
* **docs:** move the jvm spikes' dependencies to current releases ([4155bec](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4155bec5131916fb2a7f05d4931b2f0fb9b1086b))
* **docs:** move the npm, .net, python and swift spike pins ([1859932](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1859932e663fbe4033569a81139c56e390a73a8f))
* **docs:** move the rust spikes' dependencies to current releases ([4071ccb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4071ccb5ee3b137c777c5f1f25e076dc1001ac62))
* **docs:** port the jni spike to the jni 0.22 api ([1e815b9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1e815b97fd5ee767513b1b0fe23c9002cbed8d34))
* **dotnet:** move the sdk to 11.0.101 past the december advisories ([08e2fd7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/08e2fd7bdc56e8cc1c87edae518aa933a0fd3521))
* **dotnet:** move wasmtime to 50.0.1 and the other nuget pins ([6c7f231](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6c7f2310e24adbd14274437048cf2cca3c63a977))
* **dotnet:** move wasmtime to 50.0.5, past three advisories ([6f75af9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6f75af924e5c5ef4c8ab5039f364105b2d4617bb))
* **dotnet:** regenerate lock files for the november sdk patches ([7df9205](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7df92057dcf9e0afe1ed71b5fb80159c273d6193))
* **dotnet:** restore the floor tests on system.text.json 11.0.1 ([ae3e93b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ae3e93b1e4a1db525e6a3674a8a7b37558d27e28))
* **go:** move govulncheck to 1.11.0 in the tools module ([0505d28](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0505d282efcb6aeb188b92064166456de566610a))
* **java:** move bouncycastle to 1.87 and test 1.86 as the floor ([7c60327](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7c60327af53157974381db09850c0accc907a7d3))
* **java:** move endive to 1.3.1 and surefire to 3.7.0 in java-wasm ([402f57f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/402f57ffbe0ef4f7ffc7f8ab806a788354211267))
* **java:** move jackson to 2.23.0 and build-helper to 3.8.0 ([57da2e0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/57da2e075cb8b87f3c26691aba33fe8d61ec2f60))
* **java:** move jackson to 2.23.1 ([32744be](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/32744be45cf717569cd5d8d4e0b8192f9c23f692))
* **java:** move surefire to 3.7.0 ([a226af2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a226af2d2a21d78efafa3b43382dda6556cca6fa))
* **jvm-interop:** move scala-maven-plugin and surefire ([3e2fdbc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3e2fdbc2e8e22dd911d05a59150aebd0ab57ca8f))
* **node:** drop the worker example's ws override ([3bf9249](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3bf9249e49643d450405c99fd48ecf81b03d9e86))
* **node:** move jco to 1.43.0 ([48b5a96](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/48b5a965e2a5a0eff87c27b355bdb48de79ee948))
* **node:** move playwright to 1.66.0 and oxlint to 1.97.0 ([a15885a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a15885a6f3a4724871524e70f6f75f27ad6685f5))
* **node:** move the deno and workerd smokes and both overrides ([741506f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/741506f4dff83c5bd53a9c02510014f632e5e025))
* **node:** move the minimatch override to 11.0.5 ([623577f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/623577fb9f892e93d3a41c38132fa2330c99a79f))
* **node:** move the minimatch override to 11.0.8 ([0a8910a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0a8910a1916d8632408914d23276b59ee6469821))
* **node:** move the minimatch override to 11.0.9 ([8e05d13](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8e05d13316a83ad1a43734f55d5e8b3ff2e11e6c))
* **node:** move the tar override and the workerd smoke ([20d8c1e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/20d8c1ea21f706ba6b4aa0d2b89048cee08645b7))
* **node:** move the worker example's sharp and ws overrides ([add202c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/add202c744d2d26e5ea0b6eebe8ee015a88a2f17))
* **node:** move the worker example's wrangler to 4.173.1 ([4076ca0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4076ca08b4e1ec62d06e8de4f1187de542f9b8cd))
* **node:** move the workerd runtime smoke to 1.20261113.1 ([69731ed](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/69731ed4d0fc3f18315541be4672ea67f1c5bf07))
* **node:** move the workerd smoke and the minimatch and tar overrides ([e4386eb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e4386eb6e0ad17f15ec9165f844bfeaba0cff6d9))
* **node:** move the workerd smoke and the minimatch override ([b6f81d2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b6f81d29aaa5c66f438086aa3c7199a7bbe4807d))
* **node:** move the workerd smoke, both overrides and two lints ([ab5b5ca](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ab5b5ca9a946bcc5519b762bc37104fbf31db460))
* **node:** override tar and ws past their advisories ([cbb2197](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cbb219770eb95b4f30273566b19e07ee976589e0))
* **php:** move composer/semver and symfony/finder in the lock ([9afce44](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9afce4466f74a3cea2adb704b42b326a0cab6fab))
* **php:** move nikic/php-parser to 5.10.0 in the lock ([8bef9ff](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8bef9ff3045d5b46fd93587ea93c043781531812))
* **php:** move phpunit to 11.5.58 ([eef3fbd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/eef3fbdd1b6d5b2d28161af9a738ceeeb36da54b))
* **python:** move platformdirs to 4.15.1 in uv.lock ([8bb75c2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8bb75c2eab0509ab278d9f051874b16d1aeabaff))
* **python:** refresh uv.lock past the cooldown ([11254c8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/11254c8453bb59b4ced14725afe2893d33a52ba5))
* **repo:** move the reproduce image's rustup to 1.29.3 ([e25b304](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e25b304d39a6e61e1255d8994acc16b73c0a0946))
* **repo:** move the wasm-tools pin to 1.263.0 ([a4ad16a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a4ad16a46774a7faa2ab0ec5696fb578ce2a80be))
* **ruby:** refresh the test and tools locks past the cooldown ([f5d8ce6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f5d8ce61ff37ecb521aa743f09265dc34997bee7))
* **ruby:** refresh the test and tools locks past the cooldown ([eb902be](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/eb902bec88061437e50b589a69113d787bf23707))
* **rust:** build aprv-server on the rust 1.100.1 image too ([ebf5cc6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ebf5cc6b066940f06bf9fbdb8f4ce111245c7619))
* **rust:** hold rust 1.100.0 back until its image clears the cooldown ([fc30a1c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fc30a1c86fa6d88cb2f8e5969e819674e3bb837a))
* **rust:** hold the core on serde_json 1.0.154 until its verdict call ([547c01a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/547c01a0538fed721189476e8e2f966325b0bebf))
* **rust:** hold the distroless digest back until it is seven days old ([c9b7dba](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c9b7dba5139b7591f2f3c31a71332ac047f96c68))
* **rust:** link aprv.wasm without rustc's self-contained crt and libc ([6a0aec1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6a0aec14c6800d690801c414ea61abf1107913f5))
* **rust:** move off the yanked pin-project-lite releases ([5852fce](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5852fce0c38ab1874662a7ab956c3da2a2a78814))
* **rust:** move openssl to 4.0.4 ([787bf1b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/787bf1b1fc34bc0aa4d0b62277909dddbe906d43))
* **rust:** move rustix to 1.1.6 outside the audited workspace ([ff8f120](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ff8f120189900ef00f59a3d28445c8978c0f4271))
* **rust:** move serde off the yanked 1.0.229 ([ec6ee29](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ec6ee29d43e66d022334be43831f8967d935454c))
* **rust:** move serde off the yanked 1.0.229 ([bb7d480](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bb7d480556fda7f93f127bedb91bf672521b2636))
* **rust:** move serde off the yanked 1.0.229 ([15dd87b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/15dd87b8427561f43b958051a767fb49247e7e24))
* **rust:** move serde_json to 1.0.157 past two advisories ([37d9b2b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/37d9b2b96b8d8494408ba78b6590b1bca077bd71))
* **rust:** move the pinned toolchain and the server image to 1.100.0 ([08a731f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/08a731f172740ff393a729e84c6edc084865ad7e))
* **rust:** move the server image's distroless base to the 11-12 digest ([3cb306d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3cb306db652e4454e122e933970c3ebecb99b4a6))
* **rust:** move the wire schema test to jsonschema 0.64.0 ([ddcc13c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ddcc13c348f501a61b697187a22804dd005e86e9))
* **rust:** move the wire schema test to jsonschema 0.64.1 ([ca82ea0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ca82ea0e9de1c216a91a322f7ee487fb964b4457))
* **rust:** move wasi-sdk to 35 and trap poll_oneoff in the shim ([c6c3f9c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c6c3f9c014d21e97d3ea2101fca82f97ce43eb81))
* **rust:** move wasm-tools to 1.264.0 ([01bc4af](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/01bc4af1d24dcc8a15320e0353b40aebfdd71d0c))
* **rust:** move wasmtime to 51.0.1 past thirteen advisories ([e94d6f2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e94d6f258675ab232f7c43d4c4995a88aaac7730))
* **rust:** move wasmtime to 51.0.2 and refresh the five locks ([3be82d2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3be82d23911e9531696872c0ed733223397b5314))
* **rust:** move wit-bindgen to 0.64.0 ([1f6767f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1f6767f8252ebf79e8deebc4b98130977b02f6fd))
* **rust:** move wit-bindgen to 0.64.1 ([b28fdd2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b28fdd29e07b62d9de71abc211f391d926a89318))
* **rust:** refresh the five cargo locks past the cooldown ([79d7037](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/79d7037980f8f77ab8cbc40860a05c5448edbe15))
* **rust:** refresh the vendored openssl-sys to 0.9.118 ([b0d61f8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b0d61f859619f7e58d07925a2752bee44956f172))
* **swift:** move swift-asn1 to 1.7.6 in the resolved files ([6f97fa5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6f97fa598da790319e1be0c97b7a5af7fdfb7aac))
* **swift:** move swift-crypto to 5.3.0 in the resolved files ([9031be2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9031be2dac0eb6ac589d7fd5d082a1ddb48cb811))
* **swift:** pin the bench and fuzz packages to swift-crypto 5.2.0 too ([cca4a68](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cca4a6819a2d03b4c814a346db42bfda09efd2ef))
* **swift:** pin the bench and fuzz packages to wasmkit 0.5.0 too ([c4ce9f3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c4ce9f3c196e1c3da310da765f91066647b71912))

## [0.13.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.12.0...v0.13.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **rust:** TrustAnchor::from_der and TrustAnchor::from_pem are no longer public. Use TrustAnchor::from_der_or_pem(bytes), which reads DER or PEM by the bytes and returns a Vec<TrustAnchor> that goes straight into Config::builder().roots(...). PEM must start with its first -----BEGIN line (after any whitespace); from_pem skipped text before it. The crate has never been published to crates.io, so only git and path dependents are affected.
* **rust:** aprv.wasm, the aprv.component.wasm and aprv.wit release assets export aprv:verifier/verify@0.2.0 and import aprv:verifier/host@0.2.0; a host bound to @0.1.0 refuses them, and `aprv --component` refuses a 0.1.0 component. `aprv info` and `GET /v1/info` report "abi": "aprv:verifier@0.2.0". X-Aprv-Now-Ms and `--now-ms` accept 0 to 9223372036854775807; a larger value is a 400 or a usage error, where it used to be a clock. A PHP package of this release refuses a separately deployed aprv of an earlier release over its HTTP transport, since the abi strings differ; install the aprv binary of the same version.
* **rust:** aprv_openssl::verify_path, PathOutcome, PathProblem and PathProblemKind are now under aprv_openssl::__internal, which is doc-hidden and not covered by semver, and Certificate::may_issue_certificates needs the test-seams feature. The adapter serves the core only and has never been published to crates.io; nothing outside this repository should call it.
* **rust:** Failure::new, JsonPayload::new and Default for ReceiptPayload and InAppPurchase are gone, and the two structs can no longer be built with a struct literal outside the crate. Code that built them for its own tests should mock the call that returns them, or verify a receipt it signs under a root passed to Config::builder().roots(...). __internal (doc-hidden, never covered by semver) loses openssl_version, and datetime, path and decode_x5c_entry need the test-seams feature. Neither crate is on crates.io yet; this affects git and path users.
* **python:** the Python package now requires Python 3.11 or later. pip on Python 3.10 keeps resolving the last release that supported it.

### Features

* **rust:** add per-call time to the core verifier ([6d79419](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6d7941984cc56721b281bb4c8e602567b1a952fe))
* **rust:** move the wasm abi to aprv:verifier@0.2.0 ([4ac6f67](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4ac6f6736c70d2a5b3a1d9bf7e0099f7c25e5936))


### Bug Fixes

* **ci:** close five gaps in the pin and support-matrix watchers ([18775a9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/18775a94a92e6839f73f623d63bb8a2632ed8dc3))
* **ci:** fail the spike's verify when a non-musl target has no c abi ([a88c74f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a88c74f86752ce390de06fec7d37d9cfae9a6fc2))
* **ci:** fail the wit version check when wasm-tools fails ([836b3cf](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/836b3cfd2fcfa9da5974126c4dda5f9605f8a17c))
* **ci:** harden the spike's verify, compare and reproduce steps ([2a5d98c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2a5d98c18e984cfbaefd22b7fcfadc3a3356bd06))
* **ci:** hash the ccwasm from stdin in the spike's windows legs ([31c7e16](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/31c7e168f3ea8b9f7b11229a44f87a922ad3559b))
* **ci:** keep the spike's verify to checks that fit a copied binary ([3db15ba](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3db15baf35d99bafa738a014b60bc27fc89941be))
* **ci:** skip the posix-only managed smoke on windows in the spike ([6ff45e2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6ff45e2e6e522c5a1ecff53404c6915156b722bc))
* **ci:** strip carriage returns from the spike's test executable paths ([74c5266](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/74c5266f32e3e6ecfc57ea40894ff8ca6998c574))
* **ci:** use strawberry perl for the c abi suite on windows ([d228f6f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d228f6f6a9e8ad09a5c8ad3dcff1526c61765b03))
* **dotnet:** encode no more of an input than the module is given ([c728e8e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c728e8e0712843b8fa64921a971bcfef776f7558))
* **java:** cap the -wasm server engine's idle connections ([de8b8a3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/de8b8a3088f2171ec77a9723ac2994a427bbba3d))
* **java:** close a connection returned to a closed pool ([fff488a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fff488a5147a47bc17aa040cb7dd2ec183e4676e))
* **java:** name the server sources that work where maven() refuses ([f229544](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f229544a1d9829d89cfd6c9b1dc50a777a18a2b3))
* **node:** name the roots option in the empty-roots error ([5ebc12e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5ebc12e5cf571bc7b12f121677401c76f08c6b0b))
* **php:** say macOS and Windows have no pinned aprv binary ([3ea5a96](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3ea5a96dcf28443f1cb2d02029bba28c346e94aa))
* **python:** keep a non-UTF-8 cache path from failing Verifier() ([656d0f3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/656d0f35c29abb4e1769a8ee9fc0fa0f728c6e83))
* **python:** keep the cache off for a bad HOME on platformdirs 4.14 ([4c11db8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4c11db8c37af2adc699485c046ecf61fd776aa3b))
* **release:** fail closed in the static-binary checks ([9061fa1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9061fa1eb9c47043be405bdabbe15ebfc340465e))
* **ruby:** cut an input before copying it, and run the x5c base64 probe ([f7e1979](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f7e19793ac4eae01d270dda82f0cd2cf2448d77a))
* **rust:** answer a contained panic as an internal error at every stage ([6d4c373](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6d4c3736f4e3f6cf7eb9a66c9e30b4857ed3568f))
* **rust:** bound aprv-server connections before the token check ([146afc2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/146afc29bcd7a009f908fcac43185962d90ee6aa))
* **rust:** bound aprv-server's bodies and refuse an empty token file ([1cdcaba](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1cdcabaa19a3e59a315d06252256353c488a0bda))
* **rust:** check the envelope content for null in release builds ([0891e59](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0891e599a950091f8171afcc53d3b8d45ca54970))
* **rust:** close a connection whose response write stalls ([1176b31](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1176b31db58c4abbbaacb953ad1c22b7d9634676))
* **rust:** count jws segments without collecting them ([2b3fe57](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2b3fe57c0bddb0d9bde0fa1dfff62559ea60ddd3))
* **rust:** fingerprint the der of a pem root in the server's info ([023f074](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/023f074f8abac6f73dac582589fd70f8d46e4dcf))
* **rust:** hold the server's worker permit until the guest call ends ([2da6de0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2da6de0abf3cfb78165a29499906a6a759dca0b9))
* **rust:** let a broken clock outrank an earlier signerinfo failure ([098c75b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/098c75badb287d63ea29a02c9a056a849fba54a2))
* **rust:** refuse --max-connections above the semaphore's limit ([814e27e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/814e27eeda906729c64e9f635384bed87dec65d9))
* **rust:** refuse --workers values a semaphore cannot hold ([1f2dedd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1f2dedd971dcdece940922e10bcc112c3e18d0a5))
* **rust:** state aprv-server's real minimum rust version ([ff02fcf](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ff02fcffe8cfdaa8839e054afe3a43c5a61cd1e8))
* **rust:** tag the target directory build.sh creates for cargo ([d0fb17c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d0fb17cf37e7db31ea96fd6f330edfd6fe3e0571)), closes [#499](https://github.com/emindeniz99/apple-purchase-receipt-verifier/issues/499)
* **rust:** try each embedded copy of the signer certificate once ([5af2541](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5af2541c71040be7bf0b631dae999863a9ff80cc))


### Code Refactoring

* **ci:** export toolchain-watch's registry readers ([abb2065](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/abb206595694e7943fe1dc389c14dff817890611))
* **dotnet:** bind aprv:verifier@0.2.0 ([8983d4f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8983d4f4ba9fdc945e84e4d3536aea47b7be04e1))
* **go:** bind aprv:verifier@0.2.0 ([5e5c184](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5e5c184f96efadd5f720852309a399fc2b610596))
* **java:** bind aprv:verifier@0.2.0 in the -wasm artifact ([fab9d27](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fab9d27850ddf21ecc1cfacaaa8466487f508054))
* **node:** bind aprv:verifier@0.2.0 ([a53394d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a53394dba4819732e06b2f59a6550e7b57823180))
* **php:** expect an aprv that binds aprv:verifier@0.2.0 ([6894626](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6894626cb74b91f0ea02ff164867a8f8315a2490))
* **python:** bind aprv:verifier@0.2.0 ([c6398c6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c6398c616fc70e1c499a19ba823d758b5748e68e))
* **ruby:** bind aprv:verifier@0.2.0 ([fc903d1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fc903d1610654326b9ade4b7ebcc7eb5634a2169))
* **rust:** check for an empty root set in one place ([a5fd305](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a5fd3050ebbe2ea03b35e721915975b8aa278c40))
* **rust:** give the asn.1 helpers their own depth bound ([639cec5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/639cec5981f6f9f93726e7a3d8a4174eafd6c01e))
* **rust:** hand out the core's receipt model from aprv-surface ([bfac1e0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bfac1e0cef2acf60bee82e7f253299db1deaaf4d))
* **rust:** hand out the core's verdict types from aprv-surface ([d9ed77a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d9ed77a4b32da8235826d9c7666f848e5f506297))
* **rust:** hide the adapter's path validation behind __internal ([de22a5b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/de22a5bccebbbb96505eb02eb4dc7f24797041a1))
* **rust:** keep from_der_or_pem as the one trust anchor reader ([b8baaca](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b8baaca463fa15b9b87d79db135630b61a6d4e9f))
* **rust:** let only the verifier build payloads and failures ([f748dd5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f748dd5e16b7ce91eafe22b7a99611988e6f600f))
* **rust:** let the match arms be the one list of known attributes ([505b620](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/505b6206033c6ca78e951df99d2b65a6ba4bbabd))
* **rust:** make the receipt signer loop readable ([2cb3d83](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2cb3d83976dce957843258970676bf61d3be49d7))
* **rust:** make to_json the one writer of a receipt's json ([e88c0e3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e88c0e3062b5f290f37c41826f1194f36751f8c2))
* **rust:** read the c abi's system clock through the core ([9f49f11](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9f49f1160e22e0e899cddde733d6eb59a9419446))
* **swift:** bind aprv:verifier@0.2.0 ([43f704c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/43f704ca18a8c80d91b3d172cf650c87be88a942))


### Build & Dependencies

* **deps-dev:** Bump oxlint from 1.89.0 to 1.90.0 in /node ([f653153](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f653153d73d6c3a3d98160a1da418d16289c8455))
* **deps-dev:** Bump phpstan/phpstan from 2.3.1 to 2.3.3 in /php ([c08b0aa](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c08b0aa1fb2ba6add9af6c173d5c1d6e5c4818a7))
* **deps-dev:** Bump playwright from 1.63.0 to 1.64.1 in /node ([5640c53](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5640c53adbc1ebf6941bbe6984610b7d01785410))
* **deps:** Bump distroless/static-debian13 in /rust/server ([2c57894](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2c57894e8ee52c5033d2d52ee297bdb819eb9555))
* **deps:** Bump jsonschema from 0.60.1 to 0.60.2 in /rust ([172eb08](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/172eb08a23497d4c8869eb16c140d6ba61ea59f1))
* **deps:** Bump platformdirs from 4.13.5 to 4.13.7 in /python ([d07ac65](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d07ac654fa23f06f99f4a2a317719e2d60d8a310))
* **deps:** Bump platformdirs from 4.13.7 to 4.14.0 in /python ([dfb3b7f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dfb3b7f50e94c110b0f03fd455916cc0aecbe6de))
* **deps:** Bump ruff from 0.17.2 to 0.17.3 in /python ([6b012b4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6b012b43a8343496e87732837deb8b1b7d447f69))
* **deps:** Bump the actions group across 1 directory with 11 updates ([7c42c0d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7c42c0dd2494e7c02ebff5ba319e545d6e32e881))
* **dotnet:** bump system.text.json, xunit.v3 and testing platform ([59693b2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/59693b27dd4516e3aff7de0c5c11cf11ec55a0fc))
* **dotnet:** regenerate lock files for the late-October SDK patches ([489232f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/489232f8444647e53185f99a29ab39b237e5b004))
* **dotnet:** regenerate lock files for the late-October SDK patches ([f006781](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f00678166418f32fd155cd58b790b5994bc55910))
* **java:** format with palantir-java-format 2.103.0 ([f9b6ae9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f9b6ae9dcf0f140c5d961fe4db660e3d2cf0a30c))
* **node:** drop the weval override now that jco needs weval 0.5 ([430c906](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/430c90696c9708f015303243b7dee55c6623ef0d))
* **node:** move the weval override to 0.5.1 ([a5086bb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a5086bb31f38d2e5fd6eb312d6d17aeb83973bf2))
* **node:** override jco-std's minimatch to the patched 11.0.4 ([4b7ad0a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4b7ad0a07d7b154492394e17041c1cc9e63e338e))
* **php:** bump phpunit to 11.5.57 and symfony/process to 7.4.21 ([60ac45e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/60ac45e056fb5e81b22e7236e92e307db1e4a067))
* **python:** bump setuptools to 84.2.1 ([98f1544](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/98f15441116e643ab28c015d02ab8f4d3d72f32e))
* **python:** raise the wasmtime floor to 50.0.1 ([92295ed](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/92295ed89c1318b3a10c5a835632720c5f8ae0db))
* **python:** require python 3.11 ([86c482c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/86c482c34bbf8bbd2429ab94245fa06149b6beac))
* **release:** bump rustup to 1.29.2 in the reproduce image ([df9f509](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/df9f5090480e5fd14139c6a137690a528c815bbf))
* **ruby:** bump rubocop and the tool gemfiles' wasmtime floor ([82ad830](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/82ad8300c51d3d2460343a808298aaf4ff093270))
* **ruby:** raise the wasmtime gem floor to 50.0.0 ([933a170](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/933a170ab833a60ee5ed4dd38a8ea1af1a0d4c27))
* **rust:** build the server image from source with rust 1.99.1 ([f821765](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f821765e14bb153533032feacb983421ff4580f5))
* **rust:** bump cc, jsonschema and tokio past the cooldown ([b636905](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b6369054c4bf0f3e5e8e0c1e575266ed033549ab))
* **rust:** move aprv-server's Wasmtime to 50.0.1 ([24e96e3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/24e96e3101ed252a436236d9e7794e90a197db16))
* **rust:** move wasm-tools to 1.262.0 and wit-bindgen to 0.63.0 ([30545f2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/30545f20b8ddf0fff1d56f47aa66446afb5247f2)), closes [#439](https://github.com/emindeniz99/apple-purchase-receipt-verifier/issues/439)

## [0.12.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.11.1...v0.12.0) (2026-10-14)


### ⚠ BREAKING CHANGES

* **java:** Verifier.create in apple-purchase-receipt-verifier no longer throws IllegalStateException when apple-purchase-receipt-verifier-wasm is on the classpath too. Depend on exactly one of the two; the -wasm artifact still refuses the pair when its classes load first.
* **java:** the Version class is gone from the apple-purchase-receipt-verifier artifact. Read the version from the jar manifest instead: Verifier.class.getPackage().getImplementationVersion().

### Features

* **java:** make Environment.value() public ([b4ae20d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b4ae20d3aa89efeaee8913c1dfd51a48a3c90c80))


### Bug Fixes

* **java:** accept a seven-certificate path the builder validates ([d993e32](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d993e32e945b9f6375ef97928bb6cb5f62163fc8))
* **java:** accept any signer path the pkix builder validates ([3800624](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/38006241f6325e93a7e96586eff2cf928da59574))
* **java:** bound the cost of the certificate bag and the signer issuer ([b45ab1d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b45ab1d73e6b06c35a8359c5a214fb42965c4b25))
* **java:** bound the pss salt on signer infos instead of the label ([60f1a4d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/60f1a4df6accc6a65829261689cf2653359b22bd))
* **java:** bound the RSASSA-PSS salt a certificate signature may name ([d73c400](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d73c40004d74ea7b1887528d665a40bc4c157e02))
* **java:** cap extensions and signer info attributes before parsing ([4a439a0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4a439a0d466b4f841cf2432c861eb01fada053f6))
* **java:** compare SignerId issuers with BouncyCastle's strict style ([200797e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/200797e5c0bf5487275034ab982122d74be58970))
* **java:** count extensions after the version slot, correct the cost figure ([77e7376](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/77e737619055c2a8e778ccbb4c4700b76e892473))
* **java:** fail closed on an unnamed bcprov release, drop root holder ([af7ed62](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/af7ed628293b1a75661e1c97eb3a14645f99c63f))
* **java:** hash signed attributes as sent ([f546a93](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f546a93a44f051549d86fac88f9b96bdc99ba7b5))
* **java:** keep src/main ascii-only and free of test mentions ([c2efad6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c2efad66293e801c353493a1c5b9de0ff7a8697c))
* **java:** let only a CA vouch in the receipt certificate walk ([35021b6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/35021b69d76ad5d22f76e97b71b54f52986ff7c2))
* **java:** look for a set in an external's data value descriptor ([503db43](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/503db43fb5932a71fa749ea5c785821568f68919))
* **java:** match the signer certificate with the JDK's name comparison ([1058728](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1058728609c7c05a6df6b8faa595031144c34d91))
* **java:** name a non-CMS envelope and pin the payload's write limits ([71e31dc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/71e31dc3d3a3b57bbe8da1baa1ee98b741be5016))
* **java:** refuse a negative pss salt before bouncycastle reads it ([418f48f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/418f48f114886670d40246a7af483599029bf046))
* **java:** refuse md2 certificate labels and skip duplicate issuers ([357e8cc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/357e8cc215bce6e48bed5cfad0512d23085f0cb9))
* **java:** refuse the generic composite label before building ([2cbb571](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2cbb571f310b5980afb26dd20412995708e9151c))
* **java:** refuse the md2WithRSAEncryption signature label ([d47ab2d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d47ab2d51352fe65a402a9856c3d09bb9e9cee15))
* **java:** refuse the RSASSA-PSS signature label before building it ([c0aeab9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c0aeab9fdb4273c7fba572dfa00b32fa0a462ae3))
* **java:** refuse the slow digests before digesting the content ([84af582](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/84af5823385f23e31c1e1266022a982635bf3a23))
* **java:** say the BouncyCastle release check reads bcprov only ([8397665](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8397665956cb00916e9a76c09d4c48ddee78496b))
* **java:** skip certificates whose conversion would sort a nested SET ([7e0cf73](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7e0cf735e9b11bcc7e16805ffd096be7e7d234a4))
* **java:** stop pre-reading signer attributes and bounding date years ([8a05a3b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8a05a3b227fd251beaecfffefd26bb18e824c3b9))


### Code Refactoring

* **java:** build the JSON factory in its field initializer ([5713165](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5713165e0de9e7153567a17ec858004ff0d82fb6))
* **java:** check the Apple markers in one place ([52f051d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/52f051d7d1032ecd761167c9870e9ba28c8280ab))
* **java:** decode a vouched signer key in one place ([8d01d48](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8d01d48fdb7878fcf9537b0b82ecc90936287977))
* **java:** define the receipt size cap in ReceiptCore ([a4a9675](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a4a9675d3e83a4ed50e3a40caf6039ee478b8e70))
* **java:** drop checks and helpers java bc does not need ([cdf8968](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cdf896822bb42e31e020258676a2f355387a92aa))
* **java:** drop hand-set numbers that repeat library defaults ([95a52bd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/95a52bda23b030edad1e992102c312cfe557f79d))
* **java:** drop the dead checks and the duplicate try ([6bcfce2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6bcfce2fab903e17e2bf6337feccc7af4ec907de))
* **java:** drop the INTERNAL_ERROR cause nothing builds ([29f1eed](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/29f1eedccafc30be7d23b63f8267ef7f1cdff282))
* **java:** give the JWS chain checks non-null certificates ([2a20df4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2a20df493e421c7ff470722419c6df2533542a69))
* **java:** keep every pre-trust screen in PreTrustScreen ([b10f342](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b10f342a9dc3331713e45032d18b2f743de982cb))
* **java:** keep the fields together in defaultverifier ([8d558a6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8d558a6e4389997db0ad07ee557403b15f64447e))
* **java:** leave the label equality to bouncycastle ([a75bf82](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a75bf829d8dee23d0f4661b1dddbb017f7125607))
* **java:** move the classpath guard into the -wasm artifact ([748b6e0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/748b6e09969b27cffd571c1816068b5ca705f4de))
* **java:** move the pre-trust shape screen out of AppleTrust ([081a97a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/081a97aad5850e0bfaacf93b0e2653918a3dc163))
* **java:** name the algorithm OIDs by their BouncyCastle constants ([3a4ec7b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3a4ec7b8f4b1d325435ee81fd3cffd9253ee2e23))
* **java:** name the two base64 spellings at the call sites ([e5033c0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e5033c0cb3b25daed5cb622e8286fd5b462b4dd4))
* **java:** parse a receipt's SignedData once ([0426e0b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0426e0b962b29c3ef96b6f97eb966c5dadf5492c))
* **java:** pass the decoded signer key to the signature check ([b157ff4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b157ff40c85f09ca4fcbb09b3fb78919f0f8667f))
* **java:** put ReceiptCore's methods in call order ([ab62bb2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ab62bb20a706fb008c2c43fd92951ef1b6d4db2b))
* **java:** read a certificate entry once for the bag and the x5c ([d91a89f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d91a89f1aa93494c13af50a391f869f4e42d186e))
* **java:** read data and summary through JsonFields' member loop ([aea6935](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aea6935866a3c910fb268d58aecad04207ffc849))
* **java:** refuse a slow digest by the label's digest, one list ([b05461f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b05461f368cfd62ade6a1f5837b21f7d92d59253))
* **java:** remove the Version class ([2ca15b5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2ca15b50dc10924f16e9b798d12ab778014a3196))
* **java:** split signerInfos into a shape predicate and a rebuild ([3f644d6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3f644d627973a1aa62ed3523324387d90b5f21bf))
* **java:** split verifySignature and merge the base64 decoders ([ba08116](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ba08116e5c08204d8c21e5e488bba33f943bea47))
* **rust:** correct three statements the core makes about itself ([3fdfd97](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3fdfd9736456a974b157e4174da8eddde5585cdd))
* **rust:** drop restated library defaults and a test that pins none ([419079f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/419079fc104067e0653ec772595854bb9bb33510))
* **rust:** drop the core's own path-length bound ([aedd9ed](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aedd9ed6498702930c8aece482c5b8ab1b4f7af0))


### Build & Dependencies

* **dotnet:** regenerate lock files for the October SDK patches ([718c526](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/718c52639c8e0d024924615d4439630422d8c4aa))
* **java-wasm:** pin lifecycle plugins and turn doclint back on ([3b80660](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3b806608c311f579bb46c9004f410271f9f89424))
* **java:** pin lifecycle plugins and turn doclint back on ([53650a6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/53650a6020de9498613a3ad8a86b5e5c7feddcee))

## [0.11.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.11.0...v0.11.1) (2026-10-12)


### Bug Fixes

* **java:** answer invalid_certificate for an unknown key algorithm ([e025ec8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e025ec8770d8040ab76be5382f054ffe12f75913))
* **java:** fail verifier.create when the bcutil jar is missing ([926654c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/926654c34334dbb6bf08c16eb0b665e1eaf574c7))
* **java:** run the preload initialiser through the library's own loader ([30ca285](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/30ca285abf9fdd28dc7820e038b05bdac31b10a7))
* **java:** say the path length and its maximum when refusing a chain ([052b78e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/052b78e23d225ad080797c1ca5a6833e649aa96e))
* **rust:** build the core on openssl 4.0.3 ([bdefa05](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bdefa05ebe95e4eaf5f908d89a4719f46f408212))
* **swift:** build against wasmkit 0.4.2, which made module.types internal ([fca986c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fca986c17da748b40ed301d9de710d9c3704cdcb))


### Build & Dependencies

* **rust:** build the core with rust 1.99.0 and wasm-tools 1.261.0 ([c797cff](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c797cff34a2419669b0ef7b693e9ff0197f7e847))
* **rust:** build the server image with rust 1.99.0 ([bbb234e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bbb234ebace5025f5ee2bbbf2c8a816f5cb8f804))

## [0.11.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.10.0...v0.11.0) (2026-10-08)


### ⚠ BREAKING CHANGES

* **repo:** native cancellation reasons are nullable integers. Receipt JSON and aprv-wire include a null cancellation_reason when absent. Hand-built payload constructors use the new field order; Ruby callers must supply every Data member.

### Bug Fixes

* **dotnet:** retain the in-app cancellation reason ([87d5919](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/87d59194727cf2434ced5ce175b28bd71bbfd2f3))
* **go:** retain the in-app cancellation reason ([7f3c520](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7f3c52060ae8354ea879a2b74b9abeb2c7935200))
* **java:** decode the in-app cancellation reason ([3237096](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/32370967bd466f9ae0db9aefedde83ebcdd6a7c6))
* **java:** retain the cancellation reason in the wasm host ([882c030](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/882c030aa69a30f67a385b89d867db71b4c74705))
* **node:** retain the in-app cancellation reason ([7519d70](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7519d70afd6376423ad601f4ccd36adb90a27389))
* **php:** retain the in-app cancellation reason ([e18a222](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e18a222170e364a2ee9ce41f7ec69a9104d5a861))
* **python:** retain the in-app cancellation reason ([b4b152e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b4b152e1dfb6694bbb33c07b77b795273f58b41e))
* **repo:** include in-app cancellation reasons across packages ([1f19aae](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1f19aaeb193f3262567169829a0a4e86a6d9a9ca))
* **ruby:** retain the in-app cancellation reason ([a08eadf](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a08eadf8ab11b3b9b9e00a98b87bdfc55c0b4ed8))
* **rust:** decode the in-app cancellation reason ([7b544ac](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7b544ac96a8acf73c89f2a33cc075fd9d665fb2a))
* **swift:** retain the in-app cancellation reason ([1714f46](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1714f46284d2e8c9c52d50cf32c37a1c1c85a927))


### Code Refactoring

* **java:** share endpoint number writers ([44f2681](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/44f2681c3c135f25bdb127a9b0c4baf756880c64))
* **repo:** unify nullable receipt fields across packages ([4fbf9f3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4fbf9f3e24fd370c8af95a426994486703b5e1af))
* **rust:** share endpoint number writers ([99e667a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/99e667a8ea18b0403b9870848be54d77b01ab5a4))

## [0.10.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.9.0...v0.10.0) (2026-10-07)


### Features

* **dotnet:** map the pre-order date into the receipt payload ([300db06](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/300db065bc4bf7f675d28dee3bff8649056adb95))
* **fixtures:** pin the pre-order date and download_id null ([389a623](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/389a623483a90171496cdf1cd09e67fe476b4fdf))
* **go:** map the pre-order date into the receipt payload ([63f7f9c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/63f7f9cdd88749dff52a2baa00a218535ca2d8a1))
* **java:** map the pre-order date into the -wasm receipt payload ([1b9969f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1b9969ff02a3806c3c3faebdb9a7f877e637cec7))
* **java:** read the pre-order date and answer download_id null ([4b7f547](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4b7f547473da4098e38c5115f4db943282b92596))
* **node:** map the pre-order date into the receipt payload ([efac2f3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/efac2f3f63a724ab93fed49961981a46941a86c2))
* **php:** map the pre-order date into the receipt payload ([5f1d34f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5f1d34ff3fb2cc1e989c55cb7df00d51f4228132))
* **python:** map the pre-order date into the receipt payload ([4f9d545](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4f9d545da7f79bc42235cef0b57ab6fc4bfb65c4))
* **ruby:** map the pre-order date into the receipt payload ([b382030](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b382030050d82303d351fbcbf949b8839f14d0e5))
* **rust:** read the pre-order date and answer download_id null ([0699685](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0699685bb8886e5c07640d242cca87e8111dcec1))
* **rust:** read the pre-order date and answer download_id null ([b0526a1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b0526a1a2283044bc8c1155d70c58b026ac93cb1))
* **swift:** map the pre-order date into the receipt payload ([9701f22](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9701f2285eff406c767b78252f8171ee666c4162))

## [0.9.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.8.1...v0.9.0) (2026-10-06)


### Features

* **node:** give the Worker demo page a compare mode and a clearer layout ([b1b3c57](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b1b3c5744b768acbf87d025b6ed9d79128cd1ebc))
* **node:** run the Cloudflare Worker example on 0.8.1's wasm core ([495d679](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/495d67928b6d651cf44fd9918e25d8f385470e1c))


### Bug Fixes

* **java:** accept a critical crldistributionpoints on an intermediate ([77f2477](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/77f2477135db0ed53bbeeaf0be8e0645efb0c494))
* **java:** accept a critical extendedkeyusage on an intermediate ([904cfb7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/904cfb7ab5349037d4eb3a3acdab66376c27f232))
* **java:** answer 21009 when an in-app purchase does not decode ([dfc8bda](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dfc8bdac7f0489882d4be04ba31a94891e21e125))
* **java:** build the endpoint writer with jackson's own defaults ([e5460a6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e5460a63fe1ec305b875dada3f19ec1e3152f54e))
* **java:** keep the json floor fail-closed and immune to overrides ([4301cb8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4301cb8afdeb2a86e9b7cce182f8ddc393d99e5b))
* **java:** measure utf-8 length with getbytes, not a hand walk ([7fb492a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7fb492a622159bb33feeb81be24420d9c85a6285))
* **java:** read every signerinfo's unsigned attributes up front ([a0ee9c3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a0ee9c357663125e6c1a54151e85eb36593ce97d))
* **java:** skip the bag's attribute and other certificates ([bc6b59f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bc6b59fdd16eb914f527fe83f79daf9c213572d3))
* **java:** try a copied signer once and any signerinfo failure alone ([919e676](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/919e676b8034cc0752df5a9fafe3de9939723790))
* **java:** try every certificate a signerinfo names ([5a54118](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5a54118f660072ea210997f4493c24eafdfb1e57))
* **java:** try the next signerinfo when one uses an unknown algorithm ([9f23bac](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9f23bac8b54c411280cafa97e8769ee8c5065fe3))
* **java:** verify the cms signature with the signer's key ([e34e80e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e34e80e0e4d2083a7442abeb07df0a36a841dede))
* **rust:** answer 21009 when an in-app purchase does not decode ([ddd8e2a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ddd8e2a2e95c83991a967132dbef6485be585d21))
* **rust:** compare the certificate version as openssl's long ([654888a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/654888a9e663f4ce5daab8f3a6a3429b75e0cc43))
* **rust:** judge an app transaction's chain at its creation date ([282b735](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/282b7358c771daf9bb911c5b6a72432e08c263db))
* **rust:** read receipt dates as rfc 3339 date-times ([4d8afe5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4d8afe52d76cb8e605b1d450e92e8b9c216bf945))


### Code Refactoring

* **java:** decide q71's 21009 with the other endpoint statuses ([638dea3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/638dea32ec701c52c42b4b46688d9fc0fb32b698))
* **java:** drop checks bouncycastle and jackson already make ([5f1013a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5f1013a2a8c51f08530366e03bfdf5ad9ac7165f))
* **java:** keep the es256 64-byte signature length check ([3a80a24](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3a80a24a0e5c2e4e941d234232be38556f6a67f0))
* **java:** name the jws chain instant and pin its fall-through ([a717fad](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a717fadaf7ca803c8a7c3cfabcc02b99e6aa7187))
* **java:** parse the receipt payload once ([4254101](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/42541011a5e1d9c4959f8f172588a7f1b30e0a0e))
* **rust:** compile the test seams only for tests ([81646be](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/81646be3b95b38c421acc4577d027dcb5286284b))
* **rust:** debug-assert the shallow decode's non-null content ([1c979a5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1c979a5b61b14ccf34c3f3ce64c7384e1d28bc43))
* **rust:** drop bounds and re-checks openssl already makes ([58eaea9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/58eaea921b01e1de85617d7101de60e1b32369fb))
* **rust:** drop four duplicate checks from the receipt path ([2e77bcb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2e77bcbf453b6da33a8cb06a7b40790334c9948b))
* **rust:** drop the seam's own error drain ([5d93d14](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5d93d14c9c01b12a1fc3e4d9b8f33c2c1a1735e1))
* **rust:** judge a vouched-for target's key before its path ([a49bccc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a49bccc2dc36f6594ce0d9c4f044c14035f9950f))
* **rust:** keep only the contentType match of the attribute check ([2abe810](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2abe81000bec4c91b3fb1aec19fea57d7ed60d31))
* **rust:** parse the receipt payload once ([16ef78d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/16ef78d94d247766e8cbc710084bb1baf3964c1d))


### Build & Dependencies

* **node:** lock the worker example for every platform with hashes ([b93629c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b93629cb18cdb4f4357a7c826fe1537f71a9c405))
* **rust:** bump wasmtime to 49.0.2 for three advisories ([cc058fd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cc058fd95e05f3105640bcd276b4a1a297916b68))


### Reverts

* **java:** restore the two payload parses ([28c31de](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/28c31de085a4b696c73c173f1c54458fbe605bb9))

## [0.8.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.8.0...v0.8.1) (2026-10-04)


### Bug Fixes

* **node:** keep the build's log off stdout so npm pack --json parses ([8dcfbcb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8dcfbcba40086ff4f4bbc735a962c0870bc2c06d))

## [0.8.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.7.0...v0.8.0) (2026-10-04)


### ⚠ BREAKING CHANGES

* **java:** Verifier.create now refuses a bcprov below 1.86. A consumer whose BOM, dependencyManagement or dependency tree resolves bcprov 1.81 to 1.85.x gets IllegalStateException from Verifier.create, naming the bcprov it found. This is intended: those releases lack the ASN.1 nesting bound (before 1.84) or the CVE-2026-12860 fix (before 1.85). Resolve bcprov, bcutil and bcpkix to 1.86 or later.
* **node:** defaultConfig() is removed from both entry points, the default one and /web. Use createConfig(), which with no options is Apple's three roots and the system clock (a Promise of it on /web, as before).
* **swift:** Config.defaults(), Config.builder() and ConfigBuilder are removed. Use Config() for Apple's roots and the system clock, and Config(roots: r, clock: c) in place of Config.builder().roots(r).clock(c).build(). Verifier(config:) now throws ConfigError where ConfigBuilder's roots(_:) and build() did, so callers write try Verifier(config: config).
* **go:** DefaultConfig() is removed. Use NewConfig(ConfigOptions{}), which is Apple's three roots and the system clock.
* **ruby:** `APRV::AppleStatus.for_reason` is gone. The module answers the endpoint's status itself; `AppleStatus` keeps its named constants.
* **php:** Environment::fromReceiptType() and Environment::fromJwsEnvironment() are removed; read ReceiptPayload::$environment or JsonPayload::$environment, which both take environment: (default null) when built by hand. The package needs an aprv binary or server that reports limits.max_input_bytes.
* **python:** Environment.from_receipt_type and Environment.from_jws_environment are removed; read ReceiptPayload.environment or JsonPayload.environment, which both take environment= (default None) when built by hand. The package needs a module whose init answer states max_input_bytes.
* **go:** FromReceiptType and FromJWSEnvironment are removed; read ReceiptPayload.Environment or JSONPayload.Environment(). NewJSONPayload takes the environment as a second argument, nil for none. The package needs a module whose init answer states max_input_bytes.
* **node:** environmentFromReceiptType and environmentFromJwsEnvironment are removed from both entry points; read payload.environment on a ReceiptPayload or a JsonPayload. createJsonPayload(json, environment) returns { json, environment }, the environment null when left out. The package needs a module whose init answer states max_input_bytes.
* **dotnet:** AppleEnvironments.FromReceiptType and AppleEnvironments.FromJwsEnvironment are removed with their class; read ReceiptPayload.Environment and JsonPayload.Environment instead. The ReceiptPayload constructor and JsonPayload.Create take the environment as their last argument. The package needs a module whose init answer states max_input_bytes.
* **swift:** Environment.fromReceiptType(_:) and Environment.fromJwsEnvironment(_:) are removed; read ReceiptPayload.environment and JsonPayload.environment instead. JsonPayload(json:) is now JsonPayload(json:environment:). The package needs a module whose init answer states max_input_bytes.
* **ruby:** Environment.from_receipt_type and Environment.from_jws_environment are removed; read result.payload.environment instead. ReceiptPayload.new and JsonPayload.new take environment: as their last keyword. The gem needs a module whose init answer states max_input_bytes.
* **java:** Environment.fromReceiptType(String) and Environment.fromJwsEnvironment(String) are removed; read ReceiptPayload.environment() and JsonPayload.environment(). The ReceiptPayload and JsonPayload constructors take the environment as a last argument, and the -wasm artifact needs a module and an aprv-server that state max_input_bytes.
* **rust:** Environment::from_receipt_type and Environment::from_jws_environment are no longer public; use ReceiptPayload::environment() and JsonPayload::environment(). init's accepting answer gains max_input_bytes and a verified answer gains environment, so a host that compared init's answer with {"ok":true} reads it as JSON instead.
* **dotnet:** Config.Defaults() is removed; write new Config(). Config.CreateBuilder() and Config.Builder are removed; write new Config(roots: roots, clock: clock), passing only what differs from the defaults. Passing null for roots or clock now means the default instead of throwing ArgumentNullException.
* **rust:** aprv-server answers a body over 3,145,728 bytes with HTTP 413 and the module's JSON result (TOO_LARGE, or {"status":21002} at the endpoint) instead of an application/problem+json document with code PAYLOAD_TOO_LARGE, and the CLI prints that answer on stdout before it exits 3. PHP removes Transport\InputTooLargeException: a custom Transport returns the module's answer for an over-cap input instead.
* **php:** Config::defaults() is removed. Call new Config(), which gives the same Config: the module's built-in Apple roots and the system clock.
* **ruby:** Config.defaults is removed. Call Config.new, which gives the same Config: the module's built-in Apple roots and the system clock.
* **python:** receipt.MAX_RECEIPT_BYTES, endpoint.MAX_REQUEST_BYTES, jws.MAX_JWS_BYTES and the apple_purchase_receipt_verifier.endpoint and .jws modules are removed. The caps are 3,145,728 UTF-8 bytes for a receipt and an endpoint body and 262,144 for a JWS; the module reports an input over one as Reason.TOO_LARGE.
* **go:** (*ReceiptPayload).String and (*JSONPayload).String are removed; call ToJSON() and JSON(). The six Max* constants are removed; the caps are 3,145,728 (receipt, request body) and 262,144 (JWS) UTF-8 bytes, and the module reports an input over one as TOO_LARGE.
* **swift:** maxReceiptBytes, maxEndpointRequestBytes and maxJwsBytes are removed (the caps are 3,145,728, 3,145,728 and 262,144 UTF-8 bytes). Environment.appleValue is removed; use rawValue.
* **ruby:** Config.builder and Config::Builder are removed; write Config.new(roots: ..., clock: ...). The internal Guest, InstancePool, Runtime, Wire, PayloadJson and RootsRejected are private constants.
* **python:** Config.create(roots=..., clock=...) is removed; write Config(roots=..., clock=...). Config.defaults() is removed; write Config().
* **node:** VerificationError is no longer exported. Read `result.failure.reason` instead; no method ever threw it.
* **php:** ConfigBuilder and Config::builder() are removed; write new Config(roots: $roots, clock: $clock), passing only what differs from the defaults. ReceiptPayload::idJson(), ReceiptPayload::attributesJson() and InAppPurchase::jsonValue() are removed; toJson() writes the same JSON.
* **rust:** Config::defaults() is removed; use Config::default(). The top-level decode_receipt_data function is no longer public.
* **ruby:** Config.new(roots:) and the builder no longer accept PEM Strings, as 0.7 did. Pass OpenSSL::X509::Certificate.new(pem), or the DER String.
* **node:** createConfig({ roots }) no longer accepts PEM strings, as 0.7 did. Pass the DER instead: new X509Certificate(pem).raw from node:crypto in Node, or the base64-decoded PEM body in a browser or workerd.
* **go:** the Go module needs Go 1.25 or newer. Go 1.22 to 1.24 users stay on the previous release, whose go/v* tag is unchanged.

### refactor

* **dotnet:** build Config with its constructor alone ([f6c386e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f6c386e4717464ff6be50074fef3bb31545816ac))
* **go:** build a Config one way, with NewConfig ([cdb7b11](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cdb7b118ecb82bbed72bbcb89a58bdb53e8262da))
* **go:** drop duplicate String methods and the limit constants ([9957d85](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9957d85a1c31d8bd52830dd7970722f69e5b3c62))
* **node:** build a Config one way, with createConfig ([397a4fe](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/397a4fe3c40327137427b320415c5076a9f7df56))
* **node:** stop exporting VerificationError ([97dc33f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/97dc33f60d53eba3f2600b34119c14e3053e601d))
* **node:** take trust roots as DER only, drop PEM unwrapping ([36b2337](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/36b23376db700530d31b86b62b314db7fa4f457b))
* **php:** build Config with its constructor; hide payload helpers ([0f9f085](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0f9f08544136cb606c0acb59f5cbdce9c139a389))
* **php:** drop config::defaults() for new config() ([c050443](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c0504435fbf2f39a0450dcfafdfc2fb4e6a90f91))
* **python:** build Config with its constructor alone ([a6efa7e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a6efa7e04f0263768dd399b510d3f5584851fecf))
* **python:** drop the unused size-cap constants ([aa36bfc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aa36bfc8d235b3832d8ef4068b772181c0b2a6eb))
* **ruby:** drop Config.builder; make the gem's internals private ([b4ca758](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b4ca7587474c7636f7db3905b60f30fc4fab41de))
* **ruby:** drop config.defaults for config.new ([067635b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/067635bc471bb5a7eaeee55298095c9113f43f54))
* **ruby:** remove AppleStatus.for_reason from the public API ([ac5acf9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ac5acf9861252ae0ef52d917a52e54078230f345))
* **ruby:** take trust roots as DER only, drop PEM unwrapping ([b5cc46b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b5cc46ba8b069c640249d13688a4739fd6646d39))
* **rust:** drop Config::defaults and the top-level base64 decoder ([80307bb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/80307bb4802caabda352c327a2d48b254f7ffdf7))
* **swift:** build a Config one way, with its initializer ([6389e6e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6389e6ec06fc26db2e5f7d23e8c59c81be242568))
* **swift:** drop the public size caps and Environment.appleValue ([0020ffe](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0020ffe6b4d6a7da9b3fe1c2d6652b6870665406))


### Features

* **dotnet:** take the environment and the input length from the module ([b629c92](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b629c92496a3475f6a64a6c98609727037286e0a))
* **fixtures:** pin the environment every verified case states ([b3c8091](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b3c8091385c46599ee890160adc58bc7b6a6d6f0))
* **go:** raise the floor to Go 1.25 for wazero 1.12 ([604785d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/604785d5693f7694dc01a70dc8128622d21eaff7))
* **go:** read the input length and environment from the module ([7bf4a0c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7bf4a0c1851ed0c810667b5162c05a32df1e5288))
* **java:** state the environment on the payloads and drop the helpers ([f135b62](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f135b627dae1e86b8d7364808716c76dc7860ff1))
* **node:** read the input length and environment from the module ([1086b9d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1086b9d13d131dc87bb55422b9d5cf6824d1b3d8))
* **php:** read the input length and environment from aprv ([e93ea9f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e93ea9f4c80e40faacbc8d7136a22472043ec721))
* **python:** read the input length and environment from the module ([b857e25](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b857e25541bc87cccadff88146ef1eae7c89a93a))
* **ruby:** hand a pem root string to the module as given ([945d338](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/945d338bd60bee7a6e7d75450824e49401e18de8))
* **ruby:** take the environment and the input length from the module ([ceb63f1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ceb63f13c53dfa636e3b891a00e8004bd032ba23))
* **rust:** answer an over-cap body with the module's own verdict ([bb0f412](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bb0f412d6084bc3ea1bad1eccf13d3ed4cbf9d0a))
* **rust:** read a caller's root as DER or PEM in the core ([7ecd0bc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7ecd0bc9c033792f553e7003016712812382b1d3))
* **rust:** state the environment and the input length in the answers ([c521481](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c52148136bd669bb2bfe3d6ef43ed4c2c556cdd5))
* **rust:** take Apple's .cer files and repeat --roots in aprv-server ([ad71297](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ad71297f43ce56845dabd171db443b97c84b0bd6))
* **rust:** take aprv-server's input length from the module's init ([4ee160a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4ee160ac8a7b6304174e74654b3ea0d3be4183db))
* **swift:** take the environment and the input length from the module ([0fa74bd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0fa74bd58697ce0737d8591a5aeb8d93b1ac3617))


### Bug Fixes

* **ci:** bring the differential's recorded rows up to date with main ([8e2b91d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8e2b91d030a872c38a293a9006aabec21aa3993d))
* **ci:** close two ways past the gate's swift-crypto allowance ([51bd652](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/51bd652ba8faf4ccc25c466affa1bcdf371d365f))
* **ci:** name the release branch release-please really opens ([3eb1125](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3eb112550fa9186ea14a337f33f9998d493cf1c2))
* **ci:** skip only whole-line comments in the one-implementation gate ([17c0b1a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/17c0b1a8c620625f5314e3da7bdd4a2bff069486))
* **ci:** widen the gate's swift, ruby and python import patterns ([864154c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/864154cf0a7cf77cbf51734ef6bfa8de2e9573f2))
* **dotnet:** throw InvalidOperationException for another ABI's init ([56168c4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/56168c46218bfdd7bd6713d05260b6d65d2d5baf))
* **java:** compare the BouncyCastle version by its parts and name it ([181ead2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/181ead27fe6f558232939869a7f44c9355dd39d6))
* **java:** cut the server engine's input as the endive engine does ([fdb4b25](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fdb4b25d21aae2b4c13efeb17a94120217cc2034))
* **java:** keep the cause of a MALFORMED from an unchecked exception ([f90fb32](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f90fb32e87f1b2816cf6dda1b0c2df2bdb4714cf))
* **java:** refuse bcprov below 1.86 and a nesting bound below 9 ([6b54a2a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6b54a2a01a4ab44ae3c5e2192bdc898f9d70c01c))
* **php:** cut the input to 3,145,729 bytes before either transport ([3a3b128](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3a3b12834fc21790c370b8ce385489b7d39a8c04))
* **php:** read {} as the built-in roots in the corpus tool ([2ab185e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2ab185e51a936ce549590fef3c7be326f6b1718a))
* **php:** refuse a transport call made before open ([4fd8d53](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4fd8d53e075327ed73815d28a2deb850dd60107f))
* **php:** refuse a value option given no value or given twice ([84f347f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/84f347f81357ddb2fd33375030bbf2a5d5923f7a))
* **php:** refuse an unknown aprv-install argument instead of installing ([7a07f07](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7a07f079e7f522c81173c325a2a2d38e8c12be94))
* **php:** strip the aprv child's env and keep its answer in memory ([4361707](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/43617074b81abcc235da4c7a2b5b31f0efc99a7b))
* **python:** build the default Config with Config() in check-install ([b9dd86e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b9dd86eeec7694efcab28a2b5a2ed13706f4aa81))
* **python:** keep the cache off on a relative HOME or platformdirs error ([0705fe9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0705fe928c97ecc5bb86cddb82b9ea835f974fd6))
* **python:** let the bench's cross-port mode use the built-in roots ([2465c40](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2465c4051c07009bdfb703de86f827b863be510c))
* **repo:** answer an empty root list as the module does in Differential ([57e7d7e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/57e7d7e52eb5ba3e8652e28f224d0f65a25e3c5a))
* **repo:** restore two files the previous commit deleted by mistake ([e03ed6a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e03ed6aed8c2d5b679c4d2122ef719d38f5995bd))
* **ruby:** unwrap PEM roots with a linear scan instead of a regex ([098b61d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/098b61d80b85383b8c2a7be80ad1d9a27aaa8f10))
* **rust:** admit optional whitespace around the server's clock header ([0842d06](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0842d06e477ea686c7d33d76d89201d32c31d676))
* **rust:** compare aprv-server tokens by their sha-256 digests ([9213b0f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9213b0f1b16020d1c3ec567e14c46ad8866119d4))
* **rust:** keep the reference signedDate conversion from the raw text ([6dd248f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6dd248f60aa9cd791ddb161bc7494c972727053f))
* **rust:** refuse a $ref the embedding cannot re-anchor ([a4156b8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a4156b83dce604167810141798a91b9ef3560de1))
* **rust:** refuse an encrypted PEM root instead of asking for a password ([41941f7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/41941f722071fb4a23a084fc01912d16662f58b3))
* **rust:** refuse an init input length over the server's drain limit ([ae034a4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ae034a439f7350d1b2eb55561ad54a29b88403a0))
* **rust:** refuse dashes after a PEM delimiter in the server roots file ([3ffccc9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3ffccc96a38daba0d02f048d3a5888597264711a))
* **rust:** resolve the wire schemas' references in /openapi.json ([1e8b51c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1e8b51c82e0e8a33c4bfea8e5aa6850a22e07781))


### Build & Dependencies

* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([70ce2de](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/70ce2defa2c99fd104ed14cbbb2b8bb5bafc990b))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([ccc10cf](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ccc10cf6053740f99a5c4bdd645c407c5bdd6711))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([8c97951](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8c979510abcef5eb29df04226ffafe3612c2fe0e))
* **deps-dev:** Bump prettier from 3.9.8 to 3.9.9 in /node ([cfd1d36](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cfd1d36ad5a5c092cbb786bfd938ed9d5c6a6fe0))
* **deps:** Bump cc from 1.4.7 to 1.5.1 in /rust/fuzz ([ff924bd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ff924bd8125645f8f374750795de69f9511fdbfd))
* **deps:** Bump github/codeql-action/analyze in / ([711050e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/711050ecbdbddfadc83c8ed94b3bc2ea3e4f06d7))
* **deps:** Bump github/codeql-action/init in / ([bea264c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bea264cac9e00ccec9b5fd9fc6978c20a300cb49))
* **deps:** Bump ruby/setup-ruby in / ([ebedbb4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ebedbb4954bdba847818ee8f809d64937650d8a0))
* **deps:** Bump ruff from 0.16.8 to 0.16.9 in /python ([9485885](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9485885813d3bddb13c0cea0c53a325ccf4d7488))
* **dotnet:** depend on System.Text.Json on netstandard2.0, drop unsafe ([ae3fb1a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ae3fb1af2b6ab1d53fa7233af19cb58ed8fcd124))
* **java:** declare bcprov and bcutil beside bcpkix ([af2dd7d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/af2dd7de92bb5a184350663043e8009d4094affc))
* **java:** pin lane B's G1d aprv-server for the -wasm server engine ([942a425](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/942a4253eebfa30af7bb1bbbee4d69d151e54cb1))
* **java:** ship the module's licence texts in the -wasm jars ([3105634](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/310563493fc2dab28132e6a6c66efd69acc8b05e))
* **node:** override weval to drop the decompress archive extractor ([9560795](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/956079562d76cac11127be6b58f156ba6465fa24))
* **php:** accept symfony/process 8.x ([75be7ec](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/75be7ec05c9f78825f472903657e9dcf1abd0b67))
* **php:** require symfony/process ^6.4.33 || ^7.4.5 ([c477492](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c4774924afe0de0de3733a0e56a40f040989cdfd))
* **repo:** commit the module copies Go and Swift ship from git ([e9cff0e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e9cff0e41cc146a27a310c9a97ca9c8f7b10150d))
* **rust:** refresh the fuzz crate's stale lockfile ([228fb26](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/228fb26c02441c4aef094ab05bdacd5034d506de))
* **swift:** accept swift-crypto 3.x to 5.x ([f07e2eb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f07e2ebe8352be50d360794e723b076cf3531000))
* **swift:** depend on swift-crypto for the module's sha-256 ([cea539b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cea539b23007bcabf4c236713393cce913fd98af))


### Reverts

* **go:** keep {"roots":[]} for the built-in roots ([e33a5b5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e33a5b5f9dda84b38566a29ada0c9b9d75d80f42))

## [0.7.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.6.0...v0.7.0) (2026-09-28)


### ⚠ BREAKING CHANGES

* **repo:** the 0.6 ReceiptVerifier, JwsVerifier, VerifyReceiptEndpoint, VerifyReceiptResult and typed JWS models are removed, together with the bundle id, environment and deviceGuid parameters. See the "Coming from 0.6?" section of each port's README.
* **php:** 0.6 verified receipts whose CMS SignerInfo used RSASSA-PSS. They now fail as INVALID_SIGNATURE. No Apple receipt is affected.
* **swift:** ReceiptVerifier, JwsVerifier, VerifyReceiptEndpoint, VerifyReceiptResult, TransactionPayload, AppTransactionPayload and VerificationError are removed. Verifier(config:) with three methods replaces them; see swift/README.md's "Upgrading from 0.6" table.
* **dotnet:** every public type in the 0.6 API is gone or renamed. ReceiptVerifier, JwsVerifier and VerifyReceiptEndpoint are replaced by Verifier.Create(Config). No method takes a bundle id, accepted environments, an app Apple id or a device id, and no method throws VerificationException for input; callers switch on VerificationResult<T>.Verified / .Failure.Reason instead. See the "Upgrading from 0.6" table in dotnet/README.md.
* **php:** JwsVerifier, ReceiptVerifier, VerifyReceiptEndpoint, VerifyReceiptResult and every typed JWS payload class (TransactionPayload, AppTransactionPayload) are removed, along with VerificationException as a thrown public exception. Replace `new ReceiptVerifier(roots, bundleId)->verify(b64)` with `Verifier::create(Config::builder()->roots(roots)->build())->verifyReceipt(b64)`, then compare `result->payload->bundleId` yourself; replace `new JwsVerifier(roots, bundleId, environments)->verifyTransaction(jws)` with `->verifySignedData(jws)`, then read `json_decode(result->payload->json, true)` for the claims. Reason::InvalidReceiptFormat/InvalidJwsFormat merge into Reason::Malformed; Reason::RequestTooLarge becomes Reason::TooLarge; Reason::InvalidChain becomes Reason::UntrustedChain. Floor moves from PHP 8.1 to PHP 8.2. See php/README.md, "Upgrading from 0.6".
* **ruby:** The entire 0.6 public API is removed. ReceiptVerifier, JwsVerifier, VerifyReceiptEndpoint and VerifyReceiptResult no longer exist, and verify_receipt/verify_signed_data no longer raise VerificationError for input; they return a VerificationResult. Callers build a Config, call Verifier.create, and use Verifier#verify_receipt, Verifier#verify_signed_data or Verifier#verify_receipt_endpoint instead. See ruby/README.md's Upgrading from 0.6 section.
* **go:** The entire 0.6 public API is removed. VerifyReceipt, VerifyTransaction and VerifyReceiptResult no longer exist. Callers build a Config, call NewVerifier, and use Verifier.VerifyReceipt, Verifier.VerifySignedData or Verifier.VerifyReceiptEndpoint instead. See go/README.md's Upgrading from 0.6 section.
* **node:** The 0.6 classes and appleReceiptRoots()/appleJwsRoots() are gone. See the node/README.md "Upgrading from 0.6" table for the per-symbol replacement.
* **python:** JwsVerifier and ReceiptVerifier are removed. Construct a Verifier from Config.create(roots=..., clock=...) (or Config.defaults()) and call verify_receipt/verify_signed_data/verify_receipt_endpoint; each returns a VerificationResult (or, for the endpoint, a response JSON string) instead of raising VerificationError. apple_receipt_roots()/apple_jws_roots() are replaced by one default_roots(). Reason gained MALFORMED, TOO_LARGE, UNTRUSTED_CHAIN and INVALID_CERTIFICATE_PURPOSE in place of the 0.6 names. See python/README.md's "Upgrading from 0.6" table for the full mapping.
* **rust:** one AprvVerifier with three calls replaces the jws, receipt and endpoint handles; reason codes 1, 4 and 6 to 11 are retired and 13 to 16 added.
* **rust:** ReceiptVerifier, JwsVerifier and VerifyReceiptEndpoint are replaced by Verifier::new(Config); results are ReceiptPayload and JsonPayload, errors are Failure with the 0.7 Reason set, and the endpoint feature and its serde_json dependency are removed.
* **java:** ReceiptVerifier, JwsVerifier, AppReceipt, VerifyReceiptEndpoint, VerifyReceiptResult, TransactionPayload, AppTransactionPayload and the receipt, jws and internal packages are removed. Build a Verifier with Verifier.create(Config.defaults()) and call verifyReceipt, verifySignedData or verifyReceiptEndpoint; each returns a result instead of throwing. Read JWS claims from JsonPayload.json() with your own JSON library.

### Features

* **dotnet:** let callers build results and failures to mock IVerifier ([e8e4943](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e8e49439a8a5e361ed616232c83e2e50008a96b6))
* **dotnet:** replace public API with the 0.7 verifier surface ([3c2c7c8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3c2c7c8786a958d76c90a30ef9c42b217a2a39bc))
* **go:** port to the 0.7 verifier API ([a1f0ebc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a1f0ebcb00fef3d3078e973e0601045720d0376a))
* **java:** apply the owner's 0.7 decode and validity rules ([723ad96](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/723ad960eb97e4fece03252b8c78fe6ac8dfd669))
* **java:** probe the crypto runtime at Verifier.create ([446dab6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/446dab646bfc691e66724f0148f387b94769ced4))
* **java:** replace the verifier classes with the 0.7 Verifier API ([d4e07c2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d4e07c260bdac0abef4c71a474aabcca446ab80c))
* **java:** ship TestPki as a test-jar for callers' own tests ([a9057b0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a9057b0c015762e9e457e07d06bd1320c534e3fa))
* **node:** replace the 0.6 API with the 0.7 verifier API ([2753a31](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2753a3160124386a6f6921a76fe99e1d1775549f))
* **php:** refuse RSA-PSS receipt signers rather than verify by hand ([03a553b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/03a553bec92972cf7113880ae0bffe2e5e66a89f))
* **php:** replace public API with the 0.7 Verifier/Config surface ([1b18dc0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1b18dc030c7d973f9b49ec137070d7955e7e2630))
* **python:** replace public API with the 0.7 result-object API ([6741388](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6741388f0b1ae01c50c197c69b2bf469bc2b5e64))
* **repo:** 0.7 verifier API in all nine ports ([#170](https://github.com/emindeniz99/apple-purchase-receipt-verifier/issues/170)) ([4ebd761](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4ebd761b54962b1832b69b660beefe80da6aa2da))
* **ruby:** port to the 0.7 verifier API ([2738aae](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2738aaebefb8e4b24dfd995979628ce57a17ec86))
* **rust:** move the C ABI to the 0.7 Verifier ([6872e1d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6872e1d544b2317c747bf0757ed9719b0266c91c))
* **rust:** replace the verifiers with the 0.7 Verifier API ([0af232a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0af232adeeb0cbcf447f3f0585b39119ff2d4316))
* **swift:** replace the public API with the 0.7 Verifier surface ([43f816a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/43f816acfccf5c018e25838facf1bbc4c5ec2a76))


### Bug Fixes

* **ci:** let the NuGet smoke project restore without SmokeVersion ([bc10655](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bc10655ffb053c3962a1a4d122474eee60e51004))
* **dotnet:** copy what callers hand to the payload constructors ([6808b4e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6808b4e2ee0975d368e78baf38eedc3edbe3bba4))
* **dotnet:** drop the failure cause for reasons about unvouched input ([3254da5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3254da545ad0d433eda6109feb064564f4be5aa6))
* **dotnet:** give an unbuildable vouched key one verdict on every host ([da35114](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/da35114b01a68499b7ae41da6f4be7c6ab482d6f))
* **dotnet:** hand out copies from Config.Roots, not the live anchors ([7532de1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7532de167eb5e539abed21a316c57caa63cf84de))
* **dotnet:** hand out copies from the payload getters ([af485c1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/af485c127c7bdf0278e520b59aff42d6a45e1a94))
* **dotnet:** judge a JWS at a signedDate of long.MaxValue or MinValue ([e855f30](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e855f30b411156348bdbc650e2ca0eebaf219752))
* **dotnet:** keep JSON numbers too large for a double as text ([203971d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/203971dd2b5647efae7c0ce0807df521c3df6af1))
* **dotnet:** let a condemned signer outrank an unreadable stranger ([bef5a61](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bef5a618f26354cba6e3024fd09328cf08af2d7b))
* **dotnet:** lower the ASN.1 nesting bound from 64 to 32 ([720b317](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/720b317caa3d596b3c362fbab1c52cdd0ae7ee5f))
* **dotnet:** render pre-1883 Pacific time as tzdb LMT on every platform ([c21e9f7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c21e9f707edf88edf1366ea859db8bd0d8916b07))
* **dotnet:** render receipt dates before year 1 at the endpoint ([0ba0fe2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0ba0fe2bc8c3016b1c08ad7da7134b970fe51741))
* **dotnet:** report a failing config clock as an internal error ([ef11bb9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ef11bb961e615fa3651d171f0acdcc79c1f0ea5a))
* **go:** lower the ASN.1 nesting bound from 64 to 32 ([d50bb44](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d50bb441eaf8d319b1e69df52fbc04747130eb15))
* **go:** refuse a nil trust anchor when building a Verifier ([9a61467](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9a61467a8122459adbadbdd54fe6328c97b6090a))
* **go:** refuse signedAttrs whose attribute type OID does not decode ([0c7b2c8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0c7b2c8079934c209dbe6f88aca739a431540536))
* **java-bench:** reflect on StrictBase64, the class ReceiptBase64 became ([060b8e2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/060b8e2ccac4d0382726996286559cb0d86401a6))
* **java/fuzz:** keep the tests jar off the harness classpath ([2cdf319](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2cdf319044a6a68bfdaf678416142d986917f7d7))
* **java:** answer INTERNAL_ERROR for a missing JWS crypto engine ([880e53d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/880e53db13b870bf82da76fb8aeae1b03a9b86c8))
* **java:** apply the Java/Rust cross-review fixes ([0ca559c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0ca559c6250363991d2cb3c5c3e20c2875a29051))
* **java:** apply the owner's rules on dates, IA5, depth and JWS order ([f4d7f64](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f4d7f641d556e40697a1612b6d58a8ee8c3590de))
* **java:** build static state in Verifier.create, not on the first call ([14419d8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/14419d8209cebfacb6c5804f588704b17c4372c4))
* **java:** hold receipt attribute values to the ASN.1 depth bound ([e311c6e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e311c6e2d1353e381b0256f27a576c989ccd5c4a))
* **java:** keep an undecodable in-app SET raw, not fail the receipt ([5991da9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5991da93162727c7978ed965424ecff09cbb89c7))
* **java:** keep Version.CURRENT out of consumers' class files ([711df46](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/711df462785bf51dac46772e359861d7e8e74fb5))
* **java:** lower the ASN.1 nesting bound from 64 to 32 ([0d28abc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0d28abc05e5fa66be3b3239edfa949375db01e9e))
* **java:** make the runtime probe throw only IllegalStateException ([3621f87](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3621f878442a73ac31afe70aeb5892443b16d70e))
* **java:** treat a broken security runtime as INTERNAL_ERROR on receipts ([af405b8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/af405b846fca88a3fead8e369c1785468ef37e53))
* **java:** try every embedded certificate that carries the signer identity ([a5836d0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a5836d0c7823df7e90e740d1b051360f069c130f))
* **node:** lower the ASN.1 nesting bound from 64 to 32 ([ac5364f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ac5364faa1687b38a95913922d49460f63bce71b))
* **node:** refuse signedAttrs whose attribute type OID does not decode ([d7ac07b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d7ac07bd384da43ca17a031d77cf781789b4c331))
* **node:** try every embedded certificate that carries the signer identity ([4825b0f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4825b0f40ea06390cc9442cfa3896ce486f31be3))
* **php:** lower the ASN.1 nesting bound from 64 to 32 ([7bdf776](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7bdf7768b054eae762ab33dd72663fd7282e2f28))
* **php:** make src types honest so PHPStan level max passes ([62dd744](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/62dd744fd50bdf6e68ee303718fdf0a7d196e26d))
* **php:** refuse signedAttrs whose attribute type OID does not decode ([49101ae](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/49101aeaaa930ae1fff6c4ad385d64fa334b01cd))
* **php:** require PHP 8.2 in the Packagist manifest ([1474a70](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1474a7064ccde25d948ef5e9f0f21771c1ee2996))
* **php:** tell JSON arrays from objects in the JWS header and payload ([713e886](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/713e886e58627a109e5a8c0ab944d67134b473ed))
* **php:** write slashes unescaped in JSON output ([d254b14](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d254b147f73cbceff815da3a520526253fd04910))
* **python:** check certificate validity before the marker OIDs ([b0f5e27](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b0f5e2715f04bae2ccf99992242e9c4683fd3b3f))
* **python:** lower the ASN.1 nesting bound from 64 to 32 ([7c1a9d9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7c1a9d93dc9a0c22c44db8036f4cea1ad21a6526))
* **python:** read the clock once per call and contain its failures ([edd0a82](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/edd0a82fb7cf216201a6346f961b7a067b1c8e60))
* **python:** refuse signedAttrs whose attribute type OID does not decode ([ef1735e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ef1735ec9f71d9d614e38fe7053fbae4941bcb67))
* **python:** reject unknown critical extensions and duplicate signed attrs ([7caac1b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7caac1baba184d7db49dd2d5fb5ec77d2b4e2d2e))
* **python:** try every embedded certificate that carries the signer identity ([39da9ef](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/39da9efdaf3161fb659643ae4c0513fc37587063))
* **ruby:** lower the ASN.1 nesting bound from 64 to 32 ([672112d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/672112d5a4c8a99acd210d20543fde8399a68956))
* **rust/ffi:** keep the last repeated JSON member in the Elixir example ([148f9b8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/148f9b82f12ab9a649ad8581021b89b6be3fa112))
* **rust:** apply the Java/Rust cross-review fixes ([8b5a92d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8b5a92d88b922239b50a2f2c89f0da0841ba9f96))
* **rust:** apply the owner's rules on dates, IA5, depth and JWS order ([e1c2f47](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e1c2f4757304abc3701aa241ad86dfd054907266))
* **rust:** lower the ASN.1 nesting bound from 64 to 32 ([aec3357](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aec3357f3a197c40ca153b6076129f2d90e1d4e2))
* **rust:** refuse duplicated or mismatched contentType and messageDigest ([725a964](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/725a96449a5f9f957d1872dfeabf205d0dc9ede5))
* **rust:** refuse signedAttrs whose attribute type OID does not decode ([cc62946](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cc629469005044e49342e0bfc0cd28073bf373b0))
* **rust:** refuse unknown critical extensions and malformed certificate shapes ([e195b81](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e195b81895c84249df27c62bc402656ad15176a5))
* **rust:** try every embedded certificate that carries the signer identity ([b7fe94e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b7fe94e7ee9114d68e4b3853223a38043dca598b))
* **swift:** bound ASN.1 nesting at 32 before swift-asn1 parses ([8151bb8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8151bb8dd07c7d66fe6422cb8e30150e186110f7))
* **swift:** check x5c signatures before building the certificates ([2ae174f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2ae174fb194345f6b2521d9f449c572edb833e30))
* **swift:** read signed payload fields last-wins in conformance harness ([90f993b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/90f993bdc2aa6f63dccaec0a1b3e912ee5a291af))


### Reverts

* **docs:** remove the 0.7 port brief ([bd99617](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bd99617b95c1eed05a634749b7021caf7beed0cc))

## [0.6.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.5.1...v0.6.0) (2026-09-24)

### Read first

* **Breaking release.** Every port drops its max-signed-age freshness policy (`STALE_PAYLOAD`, the JWS clock options) and its `isActiveAt` entitlement helper, returns a result object from the verifyReceipt endpoint, caps requests and receipts at Apple's 3 MiB, accepts only canonical standard base64, and reports Apple-signed content it cannot read as `INTERNAL_ERROR` (21009). Each port's README has an "Upgrading from 0.5" section; the entries below give the exact changes.
* **Known issue: legacy receipts fail on RHEL 9 in five ports.** RHEL 9's DEFAULT crypto policy makes the system OpenSSL refuse SHA-1 signatures, and Apple's legacy receipt chain and signature use SHA-1, so a genuine legacy receipt answers `INVALID_CHAIN`. Affected: Ruby, PHP and .NET always; Python with the distro `cryptography` package; Node with RHEL's `nodejs` package. Rust, Go, Swift and Java are unaffected, and so are StoreKit 2 JWS and modern receipts. Workaround until the fix: `update-crypto-policies --set DEFAULT:SHA1`.
* **Swift users of 0.4.0 to 0.5.1: upgrade.** Release builds of those versions crash on a genuine receipt on Linux x86_64 under Swift 6.3.3 (a miscompiled throw path, fixed in #126). Debug builds and tests pass, so CI does not show it.
* **Java: the receipt signer's algorithm is no longer restricted.** Any algorithm verifies when the signer chains to a pinned Apple root and carries Apple's marker OID, so a change on Apple's side cannot reject genuine receipts. The other ports still accept RSA with SHA-1 or SHA-256 only.
* **Java: certificate keys are decoded only after a pinned root vouches for them.** A receipt or JWS padded with huge RSA keys no longer costs seconds of CPU, and an extra certificate the chain does not use is ignored instead of making a genuine receipt `INVALID_RECEIPT_FORMAT`.
* **Java runs all cryptography on its private BouncyCastle provider**, so `jdk.certpath.disabledAlgorithms` and the JVM provider list no longer affect a verdict. Entries below about a JVM start-up check and a Java signature-algorithm allowlist describe steps this release later replaced.


### ⚠ BREAKING CHANGES

* **java:** TransactionPayload.isActiveAt(Date) is removed. Read revocationDate() and expiresDate() yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **swift:** TransactionPayload.isActive(at:) is removed. Read revocationDate and expiresDate yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **rust:** TransactionPayload::is_active_at is removed. Read revocation_date and expires_date yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs. The C ABI never exposed it and is unchanged.
* **dotnet:** TransactionPayload.IsActiveAt is removed. Read RevocationDate and ExpiresDate yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **php:** TransactionPayload::isActiveAt() is removed. Read revocationDate and expiresDate yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **ruby:** TransactionPayload#active_at? is removed. Read revocation_date and expires_date yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **python:** is_transaction_active_at is removed. Read revocationDate and expiresDate yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **node:** isTransactionActiveAt is removed from both entry points. Read revocationDate and expiresDate yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **go:** (*TransactionPayload).IsActiveAt is removed. Read RevocationDate and ExpiresDate yourself, and handle grace periods, upgrades and refunds from renewal info or Apple's server APIs.
* **java:** the five- and six-argument JwsVerifier constructors (maxSignedAge, clock) are replaced by one four-argument constructor taking appAppleId, and Reason.STALE_PAYLOAD no longer exists. Check signedDate() yourself where a freshness window fits.
* **swift:** JwsVerifier.init no longer takes maxSignedAgeMillis or clock, and VerificationError.Reason.stalePayload no longer exists. Check signedDate yourself where a freshness window fits.
* **rust:** JwsVerifierBuilder::max_signed_age and JwsVerifierBuilder::clock are removed, and Reason::StalePayload no longer exists. In the C ABI, aprv_verifier_new_jws and aprv_verifier_new_jws_with_roots no longer take max_signed_age_secs, aprv_verifier_new_jws_with_roots_and_clock is removed and APRV_REASON_STALE_PAYLOAD (11) is retired. Check signed_date yourself where a freshness window fits.
* **dotnet:** the JwsVerifier constructor no longer takes maxSignedAge or clock, and VerificationReason.StalePayload no longer exists. Check SignedDate yourself where a freshness window fits.
* **php:** JwsVerifier no longer takes maxSignedAgeSeconds or clock (passing them throws InvalidArgumentException), and Reason::StalePayload no longer exists. Check signedDate yourself where a freshness window fits.
* **ruby:** JwsVerifier.new no longer accepts max_signed_age_seconds: or clock: (both now raise ArgumentError), and Reason::STALE_PAYLOAD no longer exists. Check signed_date yourself where a freshness window fits.
* **python:** JwsVerifier no longer accepts max_signed_age_millis or clock, and Reason.STALE_PAYLOAD no longer exists. Check the payload's signedDate yourself where a freshness window fits.
* **node:** JwsVerifierOptions.maxSignedAgeMillis and JwsVerifierOptions.clock are removed (maxSignedAgeMillis now throws a TypeError), and Reason.STALE_PAYLOAD no longer exists. Check payload.signedDate yourself where a freshness window fits.
* **go:** JWSVerifierOptions.MaxSignedAge and JWSVerifierOptions.Now are removed, and ReasonStalePayload is no longer part of the vocabulary. Check payload.SignedDate yourself where a freshness window fits.
* **repo:** fixtures/cases.json drops maxSignedAgeSeconds, the STALE_PAYLOAD reason and clocks on verifyTransaction, verifyAppTransaction and verifyRaw cases; the C ABI manifest drops the maxSignedAgeSecs key. Runners must stop passing these.
* **rust:** TransactionPayload::from_claims and AppTransactionPayload::from_claims return Result<Self>. Callers add ? or handle the INTERNAL_ERROR.
* **repo:** INTERNAL_ERROR is now a verifier reason. Receipts whose chain and signature verify but whose payload does not parse (bad attribute shape, an attribute type above 2^31-1, an unreadable date or value, a malformed in-app purchase, zero-length content, a bound hit in the payload) move from INVALID_RECEIPT_FORMAT / 21002 to INTERNAL_ERROR / 21009. Payload defects under an untrusted or expired chain now report the chain reason, and spliced payloads under a valid chain report INVALID_SIGNATURE. Changed vectors: receipt/reject-attribute-type-above-int32-max, receipt/reject-attribute-type-that-truncates-to-a-modelled-type and receipt/reject-empty-encapsulated-content (now INTERNAL_ERROR), and endpoint/attribute-type-above-int32-max-answers-21002, renamed ...-answers-21009 (21002 to 21009). Integrators must not deny a user on INTERNAL_ERROR; it is deterministic, so alert and escalate rather than retry.
* **repo:** receipt-data, at the ReceiptVerifier string entry points and at the verifyReceipt endpoint, must be canonical standard base64. Whitespace anywhere (a trailing newline, line breaks at 64 or 76 columns, surrounding spaces), the base64url alphabet and omitted padding were accepted before and now return INVALID_RECEIPT_FORMAT, 21002 at the endpoint, as Apple does. A client that sends base64EncodedString() with no options is unaffected. An x5c entry with omitted or extra '=' padding is now INVALID_CERTIFICATE.
* **rust:** MAX_REQUEST_BYTES is 3145728 (was 1048576) and MAX_RECEIPT_BYTES is 3145728 (was 2097152), both in UTF-8 bytes. A body over the request cap fails with Reason::RequestTooLarge instead of Reason::MalformedRequest. Reason is #[non_exhaustive], so matches keep compiling; a caller that wants Apple's HTTP status should map RequestTooLarge to 413.
* **swift:** VerifyReceiptEndpoint.maxRequestBytes is 3145728 (was 1048576) and ReceiptVerifier.maxReceiptBytes is 3145728 (was 2097152). A body over the cap fails with requestTooLarge rather than malformedRequest, and VerificationError.Reason gains that case, so an exhaustive switch over it must add one; map it to HTTP 413 to answer as Apple does.
* **dotnet:** VerifyReceiptEndpoint.MaxRequestBytes is 3145728 (was 1048576) and ReceiptVerifier.MaxReceiptBytes is 3145728 (was 2097152), both counted in UTF-8 bytes instead of characters. A body over the cap fails with VerificationReason.RequestTooLarge rather than MalformedRequest. VerificationReason gains that member, so a switch over it that throws on unknown values must add a case; map it to HTTP 413 to answer as Apple does.
* **php:** VerifyReceiptEndpoint::MAX_REQUEST_BYTES is 3145728 (was 1048576). ReceiptVerifier::DEFAULT_MAX_RECEIPT_BYTES (2097152) is replaced by the fixed ReceiptVerifier::MAX_RECEIPT_BYTES (3145728), and the $maxReceiptBytes parameter of the ReceiptVerifier constructor and of verifyReceiptCore() is removed; $nodeBudget moves up to its place. Drop that argument: a leftover positional size value would now be read as the node budget, so pass nodeBudget by name if you set it. A body over the cap fails with Reason::RequestTooLarge instead of MalformedRequest, and a match over failureReason() without a default arm needs that case.
* **ruby:** VerifyReceiptEndpoint::MAX_REQUEST_BYTES is 3145728 (was 1048576) and ReceiptVerifier::MAX_RECEIPT_BYTES is 3145728 (was 2097152), both in UTF-8 bytes; the receipt string was counted in characters. A body over the cap fails with REQUEST_TOO_LARGE instead of MALFORMED_REQUEST, so a case over failure_reason needs a branch.
* **go:** MaxRequestBytes is 3145728 (was 1048576) and the receipt cap is 3145728 (was 2097152), both in UTF-8 bytes. DefaultMaxReceiptBytes is renamed to the constant MaxReceiptBytes, and the MaxReceiptBytes field is removed from ReceiptVerifierOptions and VerifyReceiptEndpointOptions; the cap is no longer configurable. A body over the cap fails with ReasonRequestTooLarge instead of ReasonMalformedRequest.
* **node:** VerifyReceiptEndpoint.MAX_REQUEST_BYTES is 3145728 (was 1048576) and ReceiptVerifier.MAX_RECEIPT_BYTES is 3145728 (was 2097152), both in UTF-8 bytes. A body over the cap fails with REQUEST_TOO_LARGE instead of MALFORMED_REQUEST, and Reason gains that member, so an exhaustive switch over Reason must handle it.
* **python:** VerifyReceiptEndpoint.MAX_REQUEST_BYTES is 3145728 (was 1048576) and ReceiptVerifier.MAX_RECEIPT_BYTES is 3145728 (was 2097152), both in UTF-8 bytes instead of code points. A body over the cap fails with Reason.REQUEST_TOO_LARGE instead of MALFORMED_REQUEST.
* **java:** VerifyReceiptEndpoint.MAX_REQUEST_BYTES is 3145728 (was 1048576) and ReceiptVerifier.MAX_RECEIPT_BYTES is 3145728 (was 2097152), both counted in UTF-8 bytes instead of characters. A body over the cap now fails with Reason.REQUEST_TOO_LARGE rather than MALFORMED_REQUEST, and Reason gains that constant, so an exhaustive Kotlin when or Scala match over Reason must add a branch.
* **php:** VerifyReceiptEndpoint::verifyReceipt(mixed $body): array is removed. Replace $endpoint->verifyReceipt($body) with $endpoint->verifyReceiptResult($body)->toResponse(). A string argument to verifyReceiptResult is parsed as the raw JSON body; the removed method answered 21002 for any string. Reason has two new cases, so an exhaustive match over Reason::cases() needs arms for MalformedRequest and InternalError.
* **dotnet:** VerifyReceiptEndpoint.VerifyReceipt(body) is removed. Replace endpoint.VerifyReceipt(body) with endpoint.VerifyReceiptResult(body).ToResponse(); a literal null argument now needs a cast to IReadOnlyDictionary<string, object?>? to pick the overload. VerificationReason gains MalformedRequest and InternalError, so an exhaustive switch over it needs two more cases. The port had no boolean production option, so nothing else is removed.
* **ruby:** VerifyReceiptEndpoint#verify_receipt is removed. Replace endpoint.verify_receipt(body) with endpoint.verify_receipt_result(body).to_response, which returns the same Hash. verify_receipt_json is unchanged.
* **swift:** VerifyReceiptEndpoint.verifyReceipt(_:) is removed; replace await endpoint.verifyReceipt(body) with await endpoint.verifyReceiptResult(body).response(). The deprecated init(trustedRoots:production:clock:) is removed; pass environment: .production for true and .sandbox for false. VerificationError.Reason gains two cases, so an exhaustive switch over it needs .malformedRequest and .internalError or a default.
* **go:** VerifyReceiptEndpoint.VerifyReceipt returns *VerifyReceiptResult instead of VerifyReceiptResponse. Replace endpoint.VerifyReceipt(request) with endpoint.VerifyReceipt(request).Response() to keep the old value. VerifyReceiptJSON is unchanged.
* **rust:** VerifyReceiptEndpoint::verify_receipt is removed. Replace endpoint.verify_receipt(&request) with endpoint.verify_receipt_result(&request).to_response(), which returns the same VerifyReceiptResponse. Code that matches on Reason exhaustively inside the crate's own match needs no change (Reason is non_exhaustive), but a _ arm now also covers the two new values.
* **node:** VerifyReceiptEndpoint.verifyReceipt(body) is removed; replace endpoint.verifyReceipt(body) with endpoint.verifyReceiptResult(body).toResponse(). A string passed to verifyReceiptResult is parsed as the raw JSON request body. The Reason union gains MALFORMED_REQUEST and INTERNAL_ERROR, so an exhaustive switch over Reason needs two more cases.
* **python:** VerifyReceiptEndpoint.verify_receipt(request_body) is removed. Replace endpoint.verify_receipt(body) with endpoint.verify_receipt_result(body).to_response(). The port had no boolean production option, so nothing else is removed.
* **java:** VerifyReceiptEndpoint.verifyReceipt(Map) is removed; replace endpoint.verifyReceipt(body) with endpoint.verifyReceiptResult(body).toResponse(). The constructors VerifyReceiptEndpoint(Set, boolean) and (Set, boolean, Clock) are removed; replace true with Environment.PRODUCTION and false with Environment.SANDBOX. verifyReceiptResult(null) is ambiguous between the Map and String overloads; cast the null.

### Features

* **dotnet:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([a5ed3b3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a5ed3b34a8d7259e8c5f95d61b7b3a7221b30712))
* **dotnet:** remove the isActiveAt entitlement helper ([2f43792](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2f43792916c2e94ea4e176d659b8d71809b7e047))
* **dotnet:** remove the maxSignedAge freshness policy ([f2c9235](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f2c92359daf5bc0ca9f88cfe057c18a0dcb5dfe8))
* **dotnet:** return a VerifyReceiptResult from the verifyReceipt API ([3eae043](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3eae0438354cdfa0405a456806c2e94528a62164))
* **go:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([8fb3610](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8fb361009fee35a0d45c980cf8ff0fa0a0306801))
* **go:** remove the isActiveAt entitlement helper ([4feeccc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4feecccdc00231a822b4bc8b8e7e33126162ba69))
* **go:** remove the MaxSignedAge freshness policy ([2a1587a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2a1587a7d46ad08184b7332e0e4cfb02aec296d9))
* **go:** return a verification result from the verifyReceipt endpoint ([b12f2df](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b12f2df57956843ebd42564d84a17321fe9d8677))
* **java:** accept any receipt signer algorithm under the pinned chain ([2ba48bc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2ba48bc3e1b835d45a79a6298e31bfdcc2eac1f4))
* **java:** add isVerified to VerifyReceiptResult ([b413fb3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b413fb3d74a00970e329a9f89b20e32c2b5f191f))
* **java:** check chain signature algorithms against the JVM at startup ([c5d2246](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c5d224606838260b2dec84eedc9d81a1a63df662))
* **java:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([cc0a8e6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cc0a8e6010b20f275345b369e26d5ce37b3365a9))
* **java:** remove the isActiveAt entitlement helper ([e26f509](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e26f5092e6ee3180ba78d41bff720e6d0f327dbb))
* **java:** remove the maxSignedAge freshness policy ([8ac4a5b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8ac4a5b8ce3164134a47e888ee40a875ee327357))
* **java:** return a verification result from the verifyReceipt endpoint ([bc66fd4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bc66fd41d3f08efa5db86bdfb68a3ce6ef4e1606))
* **node:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([972c6ed](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/972c6ed70b601cecc6ec05bc30dd5c8816808f8d))
* **node:** remove the isActiveAt entitlement helper ([7cc7ee4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7cc7ee40cb1f31c422bf5a91de9ec465eb945202))
* **node:** remove the maxSignedAgeMillis freshness policy ([0422c83](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0422c832d2e6a4314ba77f211cb2b9b1a22a2dd3))
* **node:** return a verification result from the verifyReceipt endpoint ([04dbea0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/04dbea060aa3fddcb3342941b142248c0aa4d34f))
* **php:** match Apple's 3 MiB request limit and drop the cap option ([746f282](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/746f28296a67ed0adbc4b90bb53327d161618c91))
* **php:** remove the isActiveAt entitlement helper ([321e34b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/321e34be96fbdfc0fe9e29ea2d77a1be3b4d5379))
* **php:** remove the maxSignedAgeSeconds freshness policy ([8e135c4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8e135c482cac348feeccbbc0547400615a7b7c21))
* **php:** return a verification result from the verifyReceipt endpoint ([7d5fd92](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7d5fd920ddbaba0ad151fc2905682e54f0b9bfec))
* **python:** match Apple's 3 MiB request limit in UTF-8 bytes ([0249019](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0249019bc77245eaa43b93d9e5734bf659694e2f))
* **python:** remove the isActiveAt entitlement helper ([232946d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/232946d16d3ec36b4f142b8a1c212cbbaaac6052))
* **python:** remove the max_signed_age_millis freshness policy ([465938f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/465938f3767c83fa5c1ecc9075e2daad31250b19))
* **python:** return a verification result from the verifyReceipt endpoint ([a426f0f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a426f0f3ad2a0568733f011f9ebb9073bbebdf35))
* **repo:** check receipt chain first, unreadable payload is 21009 ([95af97c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/95af97c3d8ca51e3e4e84852aaed0847aa3b7726))
* **repo:** drop the max-signed-age policy from the shared contract ([9e60711](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9e607114dbf8b6d8458720593c6687724a6b2990))
* **ruby:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([ec42a24](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ec42a24e67bd42854717ff776d93ca8f6dce6302))
* **ruby:** remove the isActiveAt entitlement helper ([00eaa12](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/00eaa1216fc00b61e8fbc65404cf9e8a6eb29c20))
* **ruby:** remove the max_signed_age_seconds freshness policy ([68fc5d7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/68fc5d76aeb4d650a9878e4580b0cc02e3d0c154))
* **ruby:** return a verification result from the verifyReceipt endpoint ([daddf56](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/daddf56a5ac8cc73aadcf9d7a107862e6451920d))
* **rust:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([21df15a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/21df15a249e762cee8dc8c2e396e57b6a05ff288))
* **rust:** remove the isActiveAt entitlement helper ([d3de677](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d3de677020112b1f88b0422a3214029391e69b45))
* **rust:** remove the max_signed_age freshness policy ([1d085d2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1d085d22b2b060bb35a9e569daa19404eaa289dd))
* **rust:** return a verification result from the verifyReceipt endpoint ([c1feb15](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c1feb1583732feb9ef4c8401d55f7b103d7762d9))
* **swift:** match Apple's 3 MiB request limit, counted in UTF-8 bytes ([5eab2bb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5eab2bb5c9228a4e45ac75102f4f7069588c6029))
* **swift:** remove the isActiveAt entitlement helper ([7aaaba3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7aaaba35a59084b3ff51d8f9175a7ebf0481cbd4))
* **swift:** remove the maxSignedAgeMillis freshness policy ([6a98457](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6a984578173f79ba9e30e95bdc707c2336ad65ab))
* **swift:** return a verification result from the verifyReceipt endpoint ([15957b7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/15957b75829e5cb0071bcd3f3fd7eaca276b28c0))


### Bug Fixes

* **dotnet:** answer INTERNAL_ERROR for a signed claim of the wrong type ([5515263](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/551526337a5f8c742ebcbba3199242285e6bb8be))
* **dotnet:** answer INTERNAL_ERROR when SHA-1 is unavailable ([54ca75e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/54ca75e1524b7e2a08d2d988981e32c847005a74))
* **dotnet:** cap receipt, request and JWS size before decoding ([6df8549](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6df8549c912c3197ec7a21c807616df4624ba5cb))
* **go:** answer INTERNAL_ERROR for a signed claim of the wrong type ([002fc8f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/002fc8f324a24783ba32a3a14cfccd8cf48cb518))
* **go:** answer INTERNAL_ERROR when SHA-1 is unavailable ([73329e3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/73329e3c049fdfd20c86f0db7bd10ba802b3d023))
* **go:** cap receipt, request and JWS size before decoding ([bce2c0b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bce2c0b120a5640800a87c95f18843194d674b5f))
* **java:** accept only UTF8String and IA5String receipt strings ([83b09d4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/83b09d463e61233120d62487abd1623758a4082f))
* **java:** allowlist the receipt signature algorithm, not only the digest ([db68e13](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/db68e13b02dfd51ce4eb6f052681bb282ca6b4b9))
* **java:** answer INTERNAL_ERROR for a signed claim of the wrong type ([514e27a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/514e27ab09ee7673ba07c344c264afd5e19d6535))
* **java:** answer INTERNAL_ERROR when the runtime lacks an algorithm ([498447b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/498447b22ffe5e33016120f12628ce8cf7970a4a))
* **java:** contain unchecked errors before the JWS signature passes ([bcdd3cd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bcdd3cda84232b873e5ee9c74cc15ced0b78349f))
* **java:** decode certificate keys only after a pinned root vouches ([bd52b42](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bd52b42599574b06b12bc05de0fc6c1688427378))
* **java:** decode certificate signatures early and guard the chain check ([ccdc172](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ccdc17214a92404e258c60a799955421c7d4752d))
* **java:** decode x5c entries as strict standard base64 ([a852b10](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a852b1056358d8d817a937b4bd958abfa0af8830))
* **java:** give an unreadable receipt certificate one verdict ([a2bac88](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a2bac886ad65211c08f6b4b232888db6f375712f))
* **java:** keep the raw cause chain out of failureCause ([6150da0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6150da041a26f7cd063236e107c0f7cda6bb4165))
* **java:** keep the verification exception as the endpoint failure cause ([7e96cca](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7e96cca211284d8c2922c76339b4825562044f87))
* **java:** map verifyRaw claim conversion failures to INTERNAL_ERROR ([2334793](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/233479360c42c2ad43ed14476feeeb4f6b6c6f37))
* **java:** replace C1 controls and Unicode line separators in messages ([9972f25](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9972f25bde29e351d7f788a55868607681eb03ed))
* **java:** report an unreadable bundled root as IllegalStateException ([099f164](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/099f164c2beb823ee1eb0ff964e37231e9304d31))
* **java:** run all cryptography on the pinned BouncyCastle provider ([dae21b2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dae21b29c441722a71153ca9cf064ca16c016758))
* **java:** sanitize third-party exception text in verification messages ([e3785f9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e3785f9d0e1dac27b1e21892c05911a8a410d0e8))
* **node:** answer INTERNAL_ERROR for a signed claim of the wrong type ([6f851e3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6f851e3c66550bd8dafb6c3b9638c381e10c55b6))
* **node:** answer INTERNAL_ERROR when the runtime lacks a digest ([37406ff](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/37406ffbeef7d2d1555c1703dc078cee059ae475))
* **node:** cap receipt, request and JWS size before decoding ([3ab44fe](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3ab44fea102c5eb811d627fb5183f4be7d1ffd0d))
* **node:** format Pacific-time dates without Intl time-zone data ([60cde45](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/60cde45b131c917b7d314063a08bda933e7ea53c))
* **php:** answer INTERNAL_ERROR for a signed claim of the wrong type ([fbc4265](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fbc426533b8ef8b0270303ff5b4264635295f2bf))
* **php:** give PHP 8.1 the memory its packed arrays need at the body cap ([4fa8c1c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4fa8c1c6c4a15afbc1a7ea6acf92b11ea9c99acf))
* **php:** raise the DER byte budget so a 3 MiB receipt is parsed ([25d31f5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/25d31f52e955f815530bd11e04d554b6915e782e))
* **python:** answer INTERNAL_ERROR for a signed claim of the wrong type ([14f1081](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/14f1081c18c8c017c637eb25095d99897138cad5))
* **python:** answer INTERNAL_ERROR when the runtime lacks a digest ([2c5d9be](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2c5d9be83e4c18d2369b0dbc5b77cf17d32d0480))
* **python:** cap JWS size and depth before decoding ([992b8d6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/992b8d6bc83d7266bc51e5230a3132a1f4d923a5))
* **python:** cap receipt and request size before decoding ([04bfc8d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/04bfc8d65801a1642c3fc79688b382d40e98d182))
* **repo:** accept receipt base64 exactly as Apple's verifyReceipt does ([5ce3d14](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5ce3d14b7e00370dd903d44876c4f281fdd22df3))
* **repo:** record the new digest of the public receipts README ([d5270ff](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d5270ff1c220521e6b6ae882b8eb6ad40d7cdcd5))
* **repo:** reject x5c entries with non-base64 characters in every port ([3d85379](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3d85379b616f739e2d52abb0602676f484228ecc))
* **ruby:** answer INTERNAL_ERROR for a signed claim of the wrong type ([fe1c71c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fe1c71c6571d191cb6287df805226012f1533cff))
* **ruby:** answer INTERNAL_ERROR when the runtime lacks a digest ([07df631](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/07df631248c3bbacfd263d230c88c2102df84a45))
* **ruby:** cap receipt, request and JWS size before decoding ([d0b1821](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d0b182164337694a425d4f1f783ed0736211031b))
* **rust:** answer INTERNAL_ERROR for a signed claim of the wrong type ([ed1e661](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ed1e6613bb6ac798ea652c3e050d9ca62f597dcd))
* **rust:** cap receipt, request and JWS size before decoding ([f9f4823](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f9f4823aa39c08af192f27c597c96b7d48123cf2))
* **swift:** answer INTERNAL_ERROR for a signed claim of the wrong type ([403680c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/403680c5c85214a3437b9a51f4d91907029d9b8d))
* **swift:** avoid miscompiled throw path in receipt signer lookup ([85add14](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/85add14878c84ac58b279dd927d0ed07a034e26c))
* **swift:** cap receipt, request and JWS size before decoding ([f04c5d7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f04c5d7ba26f714fcdb3d0d1ebfe61c84ad25a5b))
* **swift:** keep a leading byte-order mark in a parsed request body ([92ccbc7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/92ccbc7787b53da7b836d9b508a8e5b1ad2cc999))


### Performance

* **dotnet:** decode clean base64 receipts on a strict fast path ([c972c8b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c972c8b4bbdc7feb973cd9b740041964340ff9a7))
* **dotnet:** stop re-decoding certificates on every receipt ([40b44a8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/40b44a8064922382cabc47d706317cd826612dad))
* **go:** decode clean base64 receipts on a strict fast path ([8045090](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8045090e375942fd9c6bcea9e0183b5594fb6366))
* **java:** build the endpoint's trust anchors once ([9d1197a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9d1197a496e199bde7b203d1e2df9290b907a63c))
* **java:** convert the receipt signer certificate to JCA once ([7cec594](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7cec59405c7c28d8646cddc54cffcedd1f66967c))
* **java:** decode clean base64 receipts on the JDK fast path ([f082220](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f0822209986d432526781972961323eee278d5bf))
* **java:** load and pin the bundled Apple roots once ([fed3998](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fed3998b0a815a3556f9dffe83acc1ae5ad3e96f))
* **java:** parse each receipt once, without a lock per byte ([bb4513e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bb4513e4f44a670e810cf175bdf383eea6489145))
* **java:** read large endpoint request bodies from one buffer ([8c25c32](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8c25c32511238afc7625d8ea5055fa8e2af765a8))
* **java:** read plain-DER receipt attribute sets without BouncyCastle ([7359c71](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7359c71352ad8cbf84ff989c165085afe1670778))
* **java:** read receipt dates without the ISO_INSTANT parser ([26dd257](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/26dd2577ddd3b63902ba28adbfbcdd11d6a19f8d))
* **java:** read short receipt strings and integers without a parser ([5f0d797](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5f0d7976a7ecd2c3d523c366242cdff836f198be))
* **java:** render response dates without DateTimeFormatter ([c8de9b4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c8de9b4c204b2031deb43c8279a0f2cbee893d31))
* **java:** stop rebuilding CMS algorithm tables for every receipt ([17bc8f1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/17bc8f102963c151eb5fd6e133a18c43ac714edd))
* **node:** decode clean base64 receipts on a strict fast path ([917ce8e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/917ce8e6c56a6dce375440f1638997d4b000b710))
* **php:** decode clean base64 receipts on a strict fast path ([60b6dd5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/60b6dd525a093aabc9b922babfcc5c7885fe680b))
* **python:** decode clean base64 receipts on a strict fast path ([3a557e8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3a557e8c5f0ae9fe63b79ded202694546bb83100))
* **ruby:** decode clean base64 receipts on a strict fast path ([4d60df9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4d60df9ae849164bd8919952f3228e40ac74a43a))
* **rust:** decode clean base64 receipts on a strict fast path ([1c38361](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1c3836154e434a577df57b8be0bca1b1820cc949))
* **rust:** restore rsa u64_digit so RSA verify uses 64-bit limbs ([9da47c1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9da47c168ecdf922edb49088414aacfda6a042fe))
* **swift:** decode clean base64 receipts on a strict fast path ([2afcd25](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2afcd2555b90dda39efd98737d9768ede2df6569))
* **swift:** parse canonical receipt dates with ISO8601FormatStyle ([b574901](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b574901d3b7d4c6df2aa96b1330a2147fd0d7449))
* **swift:** render response dates with shared VerbatimFormatStyles ([cf2340f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cf2340f1444bf1febe33dd7d1f0a005d7f9800e6))
* **swift:** stop building a date formatter for every receipt date ([ca518cd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ca518cddf517383279aa29019d4392fadb79be85))
* **swift:** write the verifyReceipt answer with JSONEncoder ([6526c84](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6526c84cd3d6d9c28951b57a0c5fd75d7f667346))
* **swift:** write the verifyReceipt answer without JSONSerialization ([cec80fd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cec80fdc48cb9e738fe001025f6d0cb47cb5cbb2))


### Build & Dependencies

* **dotnet:** restore the lockfiles a local SDK rewrote ([68883c6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/68883c6cac23c4e50f5cbe18f218c52c305fd163))


### Reverts

* **java:** drop the hand-written receipt parsers, keep BouncyCastle ([8d7c870](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8d7c8703000f5cf7a9ce99a94606063b9a8b3bbc))
* **swift:** drop the hand-written date parser and JSON writer ([3fcaa0c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3fcaa0cc87a600b3c3e9f7e5ad2335c07cb7ce29))

## [0.5.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.5.0...v0.5.1) (2026-09-22)


### Build & Dependencies

* **rust:** bring the ffi lockfile in step with the 0.5.0 crate version ([654ccd4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/654ccd4aa69780974409347f18b4e5b6b3217887))

## [0.5.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.4.0...v0.5.0) (2026-09-22)


### ⚠ BREAKING CHANGES

* **rust:** building the crates needs Rust 1.85.0 or newer.
* **python:** the package no longer installs on Python 3.9. Stay on the last release that carried requires-python >= 3.9 if you need it.

### Features

* **dotnet:** model receipt attribute types 1, 15, 16 and 1713 ([7e3881c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7e3881c5085808b8b5e3d4fa44ad93dfe7901cbb))
* **go:** model receipt attribute types 1, 15, 16 and 1713 ([29e4e2c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/29e4e2c603d9bc26103d5d59e9dbe5142b1e4662))
* **java:** JSpecify nullness annotations on the public API ([05b7738](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/05b7738b2d23b17d654f80d764244bc0e6eb4917))
* **java:** model receipt attribute types 1, 15, 16 and 1713 ([88078ea](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/88078ea15d05e5b74b45de44644bd26d759c5437))
* **node:** model receipt attribute types 1, 15, 16 and 1713 ([9b364cb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9b364cb0524805e6e9ca4492be7cefb0ac8f9d88))
* **php:** install from the repository root so Packagist can see the package ([c7fd7ed](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c7fd7edf0b29253004fc52f13bbe4c465d38ad16))
* **php:** model receipt attribute types 1, 15, 16 and 1713 ([4e33d6d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4e33d6defe937c58ea97ee369a3facc65280ce1b))
* **php:** publish the PHP port through a root composer.json (Packagist layout A) ([fee091c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fee091c49206ee2cc02751db2dc23f147c81b5eb))
* **python:** model receipt attribute types 1, 15, 16 and 1713 ([a2d036d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a2d036dd208a4f9b98935883063fe1b915b90e25))
* **python:** raise the floor to Python 3.10 ([8cfdeca](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8cfdeca4553854e254d8bbd7ffa8f102f0dbde68))
* **ruby:** model receipt attribute types 1, 15, 16 and 1713 ([5677c2f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5677c2fa3e2fb04b0167f982fb479d3b0317c23d))
* **ruby:** type the internals so steep check passes ([41ea944](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/41ea9442bcb434ae90d45fde01a58bacb39e9d44))
* **rust:** add a clock to the C ABI and raise the Elixir example to 1.18 ([dc00bb2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dc00bb2f72d0ec29a895d8f69fad4836d7d116dc))
* **rust:** add Elixir and Python examples over the C ABI ([6eb7c1a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6eb7c1ae7fa1d19344528492ad736ed4a49348c5))
* **rust:** expose the verifier through a C ABI ([7c29885](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7c298856a9766e51e571950d81d660b23706cd09))
* **rust:** model receipt attribute types 1, 15, 16 and 1713 ([80483b0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/80483b0645f5e7b33b40d1126c002b654fa95fbe))
* **rust:** raise the floor to Rust 1.85 ([a52c00c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a52c00ce76be9c071febc8c1e156acdc1b3a0c10))
* **swift:** model receipt attribute types 1, 15, 16 and 1713 ([8b94d00](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8b94d0075c4d258194a27a06f3b2fb9e8e5140b5))


### Bug Fixes

* **java:** declare serialVersionUID and null-mark the internal package ([fa2712e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fa2712e72deaf461eefb6f55cace35017fe65383))
* **node:** refuse a non-numeric FASTLY_SMOKE_PORT in the Fastly smoke ([a00800c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a00800c84b5b3380a6ecb2275c00d806aa8b62e0))
* **node:** unwrap PEM trust roots without a polynomial regex ([77f9b52](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/77f9b525a9806a7d382bc34445abefc222bb37e7))
* **repo:** keep integers above 2^53 exact in the cases manifest ([baf255a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/baf255af04e37c90c8da9541870926264075a7d9))
* **repo:** resolve the receipt signer by identity in every port ([d160f48](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d160f4803c121f1395fe5da1fbd1d524cae1be68))
* **repo:** resolve the receipt signer by identity in every port ([a96c1b1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a96c1b1d65a45f7db574deebc338258e78d55a7f))
* **swift:** name the fuzz manifest's path dependency for Dependabot ([a6a8ab7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a6a8ab780dbb85b9bec81c3f98298130076008d9))


### Build & Dependencies

* **deps-dev:** Bump @fastly/js-compute from 3.45.0 to 3.45.1 in /node ([85293c1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/85293c1d8991528a776e90051a483812d65c28c1))
* **deps-dev:** Bump @fastly/js-compute from 3.45.1 to 3.46.0 in /node ([8ef5ca9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8ef5ca9a5f566b99a44a2ccf02818595291915a9))
* **deps-dev:** Bump com.diffplug.spotless:spotless-maven-plugin ([b883501](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b8835019c9260d17658a3c65297f5579dde1db95))
* **deps-dev:** Bump friendsofphp/php-cs-fixer in /php ([b3e3bee](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b3e3bee8b24db6c336f8a4ab7e693072ccf55470))
* **deps-dev:** Bump kotlin.version in /jvm-interop ([c82ccae](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c82ccaef79365a1b3c4e8b7ed3703a2300550d88))
* **deps-dev:** Bump org.apache.maven.plugins:maven-compiler-plugin ([8fe28b4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8fe28b4bb43843ba7495b28edaf091e3e5a1c1a2))
* **deps-dev:** Bump org.apache.maven.plugins:maven-compiler-plugin ([869082b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/869082bc115d504b1e6f8b1bb44c2e3be5379fb4))
* **deps-dev:** Bump org.apache.maven.plugins:maven-jar-plugin in /java ([1e3d20a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1e3d20acdcad26339f5cf89e9aec4392fe448e70))
* **deps-dev:** Bump org.apache.maven.plugins:maven-surefire-plugin ([8083e7d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8083e7d034e3cbf98f8475f2f9fb9e43074c30c6))
* **deps-dev:** Bump oxlint from 1.81.0 to 1.82.0 in /node ([1b2d941](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1b2d941b84834c814565f910aa855e4ff1a4539e))
* **deps-dev:** Bump oxlint from 1.82.0 to 1.83.0 in /node ([aaf6f24](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/aaf6f247f7a8082f1d7104fec122320042842eba))
* **deps-dev:** Bump phpstan/phpstan from 2.2.13 to 2.2.14 in /php ([64bf48f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/64bf48fb80d9aa0f92d728eb69f1e4f390c47045))
* **deps:** Bump actions/setup-java from 6.0.0 to 6.0.1 ([b7901b6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b7901b6c4af0db6bd725f41d469fdb863131ffb8))
* **deps:** Bump astral-sh/setup-uv from 10.0.1 to 10.1.0 ([5369f25](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5369f25daea4726ad6d7db0b2e4486b2b0ea0c9e))
* **deps:** Bump github.com/apple/swift-asn1 from 1.7.1 to 1.7.2 ([b87b0b3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b87b0b37202a16b6520595fbb5973814d875c8f5))
* **deps:** Bump github.com/apple/swift-certificates ([3a6b600](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3a6b600225e5d5ee7c4dfe05b89d4f9c15403882))
* **deps:** Bump github.com/apple/swift-crypto from 4.5.1 to 4.5.2 ([5832839](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5832839bf636afda00c101ecdd65f9e464fed859))
* **deps:** Bump golang.org/x/vuln from 1.7.0 to 1.8.0 in /go/tools ([e714746](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e7147461303f1a8ecf04b5461b0b3b9bbaa70629))
* **deps:** Bump org.apache.maven.plugins:maven-surefire-plugin ([21b8b0e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/21b8b0e4ae5b8b103c42fb49dd50a60cde8487f4))
* **deps:** Bump org.bouncycastle:bcpkix-jdk18on in /java ([4ebca87](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4ebca87c116bb47fe74adbd1d422b7f723ba9d25))
* **deps:** Bump ruby/setup-ruby from 1.321.0 to 1.322.0 ([6a40207](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6a402072f8a5d8a128b4035c77781b65b3d8d1fe))
* **deps:** Bump ruff from 0.16.6 to 0.16.7 in /python ([93d6565](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/93d656546148666bdd2e8bb74d0302df6687786a))
* **dotnet:** bump System.Formats.Asn1, Pkcs and xunit.v3 patch releases ([de75452](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/de75452af6962e642caeffc267758fd239984e6e))
* **dotnet:** regenerate lock files for the September SDK patches ([acbb40b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/acbb40beafb6158826bc0490bba230ecab9525c5))
* **dotnet:** regenerate the fuzz project's lock file as well ([c5b4037](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c5b4037b5780a51dfba5dd317db9140b88b077cf))
* **dotnet:** regenerate the library project's lock file as well ([166c6da](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/166c6da6f3849c4c114b080587e6141f48bca693))
* **go/tools:** refresh the transitive requirements of the tool module ([0005e9d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0005e9d30aec5ef334ddf0563a631cfe2fa8bfe0))
* **java:** make the build reproducible and attach a CycloneDX SBOM ([c0af613](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c0af613b626e8ab8952aa8401882451cf057f2a8))
* **node:** override weval to 0.5 so decompress leaves the dev tree ([65d20f3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/65d20f348d701bfa8281b99aa1168247d883afb5))
* **python:** keep ast-serialize 0.11.2 after merging main ([329b055](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/329b055af2b44e8c5c48e1a696497697c9e185e8))
* **python:** refresh ast-serialize in uv.lock ([bbb177e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bbb177e9b5fee640c2ce5030ba5ec0ed394b3f98))
* **ruby:** refresh the tools gemfile lock ([dcf6e94](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dcf6e94a75fff489d14142db1313b410cfc08e98))
* **rust:** redo the lock refresh with the MSRV-aware resolver ([09d4816](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/09d4816ffd1f4523cfb272fa17d6baaf6cb3dc66))
* **rust:** refresh the three lockfiles within their compatible ranges ([ab5c5fc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ab5c5fc8c1ec81abfbbebffc3ba9a69822b9062e))

## [0.4.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.3.0...v0.4.0) (2026-09-06)


### Features

* **dotnet:** add the C# port ([344a611](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/344a61172be2f30717c9b510692e1be075a11cf9))
* **fixtures:** make cases.json the normative cross-language contract ([afff3e0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/afff3e005e89fa31ec86ee4f4986b75f395c9580))
* **go:** add the Go port ([4e9fa65](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4e9fa6522cb455bd0c9b1e6ae073ebc81e2c489b))
* **java:** make the verifiers' notion of now injectable ([beaf62d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/beaf62d447ccb747b217ef0248ad349296284970))
* **node:** add a WebCrypto entry point for edge runtimes ([d49eef0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d49eef0a3dccd5d2431c82eab16a26952b3b04a4))
* **node:** make the verifiers' notion of now injectable ([af20123](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/af20123ac7053712c34e14133d19f2ead81dde8b))
* **php:** add the PHP port ([e0f3ac0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e0f3ac0bc9e84b6a8c380e49d063271fb80ed3ae))
* **python:** make the verifiers' notion of now injectable ([891e448](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/891e448bbbe91c36aef1047ee29fac947bd032b7))
* **ruby:** add the Ruby port ([3f49798](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3f497980eee9d2d1ae55819e036d5b778accbe66))
* **rust:** add the Rust port ([9eae263](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9eae2637853f9ab0a48ff67dcf2e3f991cd3d3de))
* **swift:** make the verifiers' notion of now injectable ([5f27e5c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5f27e5ce3c0cc5d2c7f93b6a6ea7385f7b1f3b1d))


### Bug Fixes

* **dotnet:** judge the receipt signer certificate before the platform CMS decoder ([4fac89b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4fac89ba3615812fe7203e67bc17529f13a6a5ce))
* **dotnet:** parse x5c[2], and read the receipt signer strictly ([65f228d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/65f228d459779f560ab4bfb6b44e5e08848f31b6))
* **dotnet:** read a whole extnValue, and let a readable non-RSA signer key be a signature verdict ([ba38caf](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ba38caf3876bd9282300f7aa09f183e7304ed935))
* **dotnet:** refuse an x5c certificate carrying one extension twice ([a967de9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a967de9a5f02987610c9f89efb39ba23959d1032))
* **dotnet:** type the x5c entries and refuse a certificate it cannot read ([691e400](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/691e400578c943692051370672873b15d21ed57f))
* **go:** match the malformed entry's identity before blaming it ([ce05086](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ce05086a8accdffce262660e46aca2bb5b7260b6))
* **go:** parse x5c[2], and name the signer before blaming the receipt ([7534f82](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7534f822dbea5337e5e6b67e772e521a667fbe5b))
* **go:** read a date claim's value, not the spelling of its literal ([be76865](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/be76865ea5056a9a7165f072d610d907c22c49c0))
* **go:** refuse a signing date that does not fit an int64 ([1350509](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/135050910990b6415cd176683fcfb82f481a331b))
* **go:** scope the system-trust premise to where a root can be planted ([a01168a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a01168afc209a57367b57d4c4384aeb18c11dc7e))
* **java:** bound input size and JSON depth, sanitize echoed input ([4baf249](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4baf249dd4df7b2e23b87fde72824f6a5437a27c))
* **java:** pin the bundled Apple roots by fingerprint ([54f72eb](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/54f72eb870a139508df8ff222ad972c352c81809))
* **java:** production-readiness findings and a Spring Boot smoke matrix ([7287a42](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7287a429e4fd91e9cfe38f8ff0866120123cdf9b))
* **java:** reject an empty or non-object JWS segment instead of throwing NPE ([d930be4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d930be467fe4f1667ad8472ae1b75b0ef5c85c2e))
* **java:** report a defective receipt signer as a certificate defect ([30067ef](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/30067efae4450e603ffb9443355853cd004b1ca0))
* **java:** require the JWS header and payload to be JSON objects ([b59f02e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b59f02e3c101a68c8a7eaa05d17404006c141c39))
* **java:** state the chain length bound and count self-issued intermediates ([ea06db7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ea06db7a2b4b3571b1cf6e65c0eaad23b4cb293e))
* **java:** type the x5c entries and refuse an unrepresentable signing date ([6d6d707](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6d6d707ea4f22bea52814c2136b51e4c9bb4bde5))
* **node:** import certificate keys as JWK so the web build works on Fastly ([15c1193](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/15c1193a546c201a8e49a65bfce737ceaf029a25))
* **node:** inline the Apple roots so bundled runtimes can use them ([82c0cb6](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/82c0cb68579cc6db72b41d5dd2f464d53fbe9317))
* **node:** parse x5c[2], and read the receipt signer strictly ([c9ef2ec](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c9ef2ec19111471db3e2df72981f0c69ed6f9dd5))
* **node:** pass the ES256 key to verify() as SPKI DER so workerd accepts it ([7246a4a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7246a4a273dfca3ce055516ee07929076dee0e75))
* **node:** refuse an x5c certificate carrying one extension twice ([d436a87](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d436a87ec2f3aee4b55b0c80d77b9739436f259b))
* **node:** reject an x5c certificate whose version or key it cannot read ([9b2cf72](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9b2cf72450d6519a6a27e81af99eab5cc104dee8))
* **node:** scope the web build's key check to the keys it builds ([47fb817](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/47fb81781e2be179f010d9f04a4102d021ac6556))
* **php:** make the committed cs-fixer config actually runnable ([23c2747](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/23c27475b7bcccb45203708eaf392dc62d030d1f))
* **php:** parse x5c[2], and blame the signer rather than the receipt ([3109113](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3109113cc88dc85f44d994933ecae51c37ece74a))
* **php:** refuse an unrepresentable signing date and an unusable x5c key ([88baee1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/88baee106147e306faa84d05749d4ba833cb2e27))
* **php:** refuse an x5c certificate carrying one extension twice ([5d27341](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5d27341828c358bbb523b94ba6588c81d1e9f0e6))
* **php:** tighten the types the static analysis found loose ([fa63277](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fa6327744423606e0ca7c53881a8043e865d5611))
* **python:** answer INVALID_CERTIFICATE for an unusable x5c public key ([8ce9ea2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8ce9ea2fa13d7eeb66000954660a2ec9786a5a75))
* **python:** parse x5c[2], and read the receipt signer strictly ([bf24985](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bf24985e6fdcaacfe2cb30eb68a25c3423c907c9))
* **python:** report a duplicate extension as a verdict, not a crash ([9cdf966](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9cdf96624de6b60bb892ac71002d5681249a94c5))
* **python:** turn five JWS-path exception escapes into typed verdicts ([84cfefd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/84cfefd581d93db354bdc1e24a826baf03a8d014))
* **release:** bump jvm-interop's library version with every other manifest ([7234614](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7234614273cb2bdf07b975a71711dc0001a88e66))
* **repo:** accept receipt base64 padding only when omitted or canonical ([d0d80b3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d0d80b39bd1b76a0408dd68f4ed31d27d3836de4))
* **repo:** check every copy of the Apple roots against certs/ ([774f8c5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/774f8c58ff86675247c9825297224b27692ec3b8))
* **repo:** decode compact-JWS segments strictly in every port ([935f62d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/935f62d2b561ed7592095fdd7096b00c69da7fe4))
* **repo:** decode receipt base64 by Apple's rule, identically in every port ([1360a4e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1360a4ed0d7b06b310a4bc6805cdd86da31110a8))
* **repo:** reconcile four places where the ports already disagreed ([141387b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/141387b04f69bb9a7cffb80444eb395ef5c3abba))
* **repo:** stop git rewriting fixture bytes on a Windows checkout ([407d785](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/407d785a60334b044287a83a410116a54ce6a86e))
* **repo:** test the impossible base64 length on the data, not the padded string ([b8a6693](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b8a66932136931c729f8b83349898f51d245a07e))
* **ruby:** keep RuboCop's default excludes so a vendored bundle is not linted ([0d8afd5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0d8afd5fa4541ba8bf237aa8fccba49ce511d127))
* **ruby:** parse x5c[2], and read the receipt signer strictly ([0d8d4d5](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0d8d4d5950c33bb5fbe8682354f9c6225576ab67))
* **ruby:** refuse an x5c certificate carrying one extension twice ([bf080e3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bf080e35e6dd61a1a22e21263d9152c18be4a037))
* **ruby:** reject an x5c certificate whose version or key it cannot read ([34abadd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/34abadd5b200ccf321aa36e2abbc0595813a8595))
* **ruby:** repair three defects the tools job exposed on its first run ([251d101](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/251d1011704568e316e3e216b9b8ef44d009fc80))
* **rust:** keep whitespace in fuzz seed paths ([3a0a520](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3a0a5206dab1eb1c55f83c9c603d6f3393617d3f))
* **rust:** parse x5c[2], and blame the signer rather than the receipt ([134dc5d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/134dc5d37bb4f3a72b371e346c8d67cfcff41052))
* **rust:** refuse an unrepresentable signing date and an unusable x5c key ([dea396a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/dea396aa6e979ed85ba6307a4ecd96e94c9462ac))
* **rust:** refuse an x5c certificate carrying one extension twice ([2dd1dd3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2dd1dd3a6c67352a7cc9a53c4bfc1f0fd1ba11a3))
* **swift:** apply the embedded-certificate bound before decoding ([7c6c20c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7c6c20cb10f1a272f834c579b83f0ef5f8244284))
* **swift:** call an unrepresentable signing date a chain failure ([33bb146](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/33bb1462eb3d9991bec8f90289ee0c04af99a9b6))
* **swift:** fail the validation-time range guard closed on a NaN instant ([5666056](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/56660560b7ce452b0d92d563ed394f75f363851f))
* **swift:** parse x5c[2], and read the receipt signer strictly ([7f62031](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7f620313d6929a83935a263d4362db4f5d77843f))
* **swift:** read a certificate's identity through a throwing accessor, not a subscript ([1c3e1d8](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1c3e1d8d27b76ca2c9d9df4682ba1416cfa77750))
* **swift:** read a certificate's identity through a throwing accessor, not a subscript ([eaaecdf](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/eaaecdf7b64b8c116238a1128a4f0d82255f272a))
* **swift:** require the JWS payload to be a JSON object ([adebba2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/adebba233f64e9bda56060d30d5c26a1b840c37b))


### Performance

* **node:** run the two TypeScript passes at once ([9003c09](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9003c093874b16db7d7cc6f383f0ae90aed15d86))


### Build & Dependencies

* **deps-dev:** Bump kotlin.version from 2.0.21 to 2.4.10 in /jvm-interop ([a34ce1e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a34ce1efcb83e220411bc3c69ff25af6efe38df9))
* **deps-dev:** Bump kotlin.version in /jvm-interop ([0ddbb56](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0ddbb56dfae4650929a3bde09dfde79b6a72ab8a))
* **deps-dev:** Bump net.alchim31.maven:scala-maven-plugin ([1af0113](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1af0113b9120f99eec656dc0a8a8bca2da8ea64f))
* **deps-dev:** Bump net.alchim31.maven:scala-maven-plugin from 4.9.2 to 4.9.10 in /jvm-interop ([5772a87](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/5772a87b207602467c3a7f7a2cbd302063faacc3))
* **deps-dev:** Bump org.junit.jupiter:junit-jupiter from 5.14.4 to 6.1.3 in /jvm-interop ([bf43327](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bf433276b880410f150f7860516654118dc38a18))
* **deps-dev:** Bump org.junit.jupiter:junit-jupiter in /jvm-interop ([20e95d7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/20e95d7302742953ef2f054dfed5cd36fd046064))
* **deps-dev:** Bump org.scala-lang:scala3-library_3 from 3.3.4 to 3.9.0 in /jvm-interop ([7667e87](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7667e876ab9a986b441548c22274df86fa1ba3de))
* **deps-dev:** Bump org.scala-lang:scala3-library_3 in /jvm-interop ([c7a0db3](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c7a0db3fa183e3baed3ee8759bb415c2dfff5052))
* **deps:** Bump actions/setup-go from 6.5.0 to 7.0.0 ([af0673a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/af0673afefda6cc7a089330bb8f00b67b435a423))
* **deps:** Bump actions/setup-go from 6.5.0 to 7.0.0 ([0bb7937](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/0bb79377aef2372109533c9a728cc282d3932779))
* **dotnet:** enable NuGet lock files and locked restore in CI ([1b61d96](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1b61d96fb34c505b0808687952f52378ad4b71f9))
* **dotnet:** keep the VSTest bridge for SDKs before 10 ([2a20ded](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2a20ded9db5790573ede4604ccbc66c0c2e93f12))
* **dotnet:** move dotnet test to Microsoft.Testing.Platform for xunit.v3 4.0 ([f1b5b89](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/f1b5b89c901204489b2536075f70fb5f4169855b))
* **java:** emit parameter names in the published jar ([59e0d61](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/59e0d615d374ab26c850b14fb0f0d66453d9536c))
* **java:** set Automatic-Module-Name and Implementation-Version ([2714d62](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2714d62aff39fc3e20ce67726d90c943b9ee0804))
* **php:** commit composer.lock resolved for the 8.1 floor ([4362430](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4362430c11af6048a10ee0fa47f7043fb69b36a1))
* **php:** regenerate composer.lock from packagist only ([bc3e4b7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bc3e4b797a2a0711cdaff146a7f3e6edd74da159))
* **python:** commit uv.lock so the matrix installs a pinned set ([caab8a4](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/caab8a441f772d041c200fa15a73a967cb7f3594))
* **release:** publish the four new packages, and say what only you can do ([1241d8b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/1241d8bb93f2391ac2f037d38604e9a45c87ab6c))
* **repo:** commit lockfiles in every port and install from them in CI ([cfaaf56](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cfaaf565e638ac6cb950c85a44f3617ddfe2dc00))
* **ruby:** commit the three bundler lockfiles and drop gemspec from the Gemfile ([7811000](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7811000618fcc97c55ac632de85045f320f958f8))
* **rust:** commit Cargo.lock and build every leg with --locked ([2a65036](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2a65036f6a3ee8382049d9918435f7ce558576d0))

## [0.3.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.2.2...v0.3.0) (2026-09-02)


### Features

* **endpoint:** accept and answer the raw verifyReceipt JSON body ([d6e2853](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d6e2853555c78180ae58bd140d9e8497ca2fddc2))


### Bug Fixes

* **endpoint:** correct the wire-contract account and close two parity gaps ([88857f9](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/88857f91b2a13c5bfea687f2ee5cd7e6b1796475))

## [0.2.2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.2.1...v0.2.2) (2026-09-01)


### Build & Dependencies

* **deps:** Bump github.com/apple/swift-asn1 from 1.6.0 to 1.7.1 ([b9c1ace](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b9c1acefc74b2b2e9baf5f22d570d5bd5872de7d))
* **deps:** Bump github.com/apple/swift-asn1 from 1.6.0 to 1.7.1 ([8d65812](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8d65812ea257f77d7d738aceb88d9b2754df6fd3))
* **deps:** Bump github.com/apple/swift-certificates ([23a2e52](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/23a2e526fdb0efbce01b742cfc81a06747a5639d))
* **deps:** Bump github.com/apple/swift-certificates from 1.18.0 to 1.19.4 ([37ff90c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/37ff90c8cfb0c155b2a6b36074e96ae071680055))

## [0.2.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.2.0...v0.2.1) (2026-09-01)


### Bug Fixes

* **ci:** fail the root watch with a diagnosis when the PKI page changes shape ([3fc8674](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/3fc86741f238dd1c5b0a6626b66bf54b8e8e8dc1))
* **ci:** scope the new-root check to the PKI page's root section ([c56496e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/c56496e5eceeecbdcbc402ea33194d898afa4105))
* **receipt:** cap embedded certificates and bound attribute integers ([8b954df](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8b954df5c80b530749d787f0d2e91de82e0874a0))
* **receipt:** contain a receipt date that overflows epoch millis ([d88d98d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d88d98dec469cb20e5c4c84e35222691b6b5d156))
* **receipt:** keep hostile input behind the declared exception type ([b626782](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b6267826a5a5963ca6c913d7cbc74d665b4fa022))
* **release:** build node before publishing so the tarball has code in it ([61bee39](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/61bee399e806957c7eef2427e3da818daee21467))
* **swift:** stop a single receipt byte from killing the process ([feb8acd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/feb8acdb68b63b365cdff74e82e0e4f98f6dda52))
* **swift:** walk one signature-selected path instead of searching the bag ([4ba160a](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4ba160a7af612c444f6ee1d4012004bb4c27c798))


### Build & Dependencies

* **deps:** Bump actions/setup-java from 5.7.0 to 6.0.0 ([33aab6d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/33aab6dc85be187087296d398d7803d3b4f22503))
* **deps:** Bump actions/setup-java from 5.7.0 to 6.0.0 ([d2766d7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/d2766d79a64e673a67143a220812203f2156814d))
* **deps:** Bump com.fasterxml.jackson.core:jackson-databind from 2.22.1 to 2.22.2 in /java ([b0fc796](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b0fc79662edab85e9339a77495857857ef3aeea1))
* **deps:** Bump com.fasterxml.jackson.core:jackson-databind in /java ([18ce6bc](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/18ce6bc9f58bdb2b2b2a0462844b1d3afd542d85))
* **swift:** require Swift 6.1, which the swift-crypto fix pulls in ([ea62fad](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ea62fad5fadfd1c5c6b6f433f587271bea3b6c4a))

## [0.2.0](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.1.1...v0.2.0) (2026-08-15)


### Features

* **certs:** pin all three published Apple roots, adding Apple Root CA - G2 ([00e191b](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/00e191ba5623b0b91622778ffc330f06298685d0))


### Bug Fixes

* **ci:** detect newly published Apple roots, not just pinned-cert changes ([715f473](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/715f47345d011eed10c941791d0c91bcb2f84acf))

## [0.1.1](https://github.com/emindeniz99/apple-purchase-receipt-verifier/compare/v0.1.0...v0.1.1) (2026-08-15)


### chore

* cut the 0.1.1 dependency and packaging release ([fae768f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/fae768fef9811b189075c589894560a528095273))


### Build & Dependencies

* **deps-dev:** Bump org.apache.maven.plugins:maven-compiler-plugin ([8c14fe7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/8c14fe7b821b96f16a94b1231400066135e69d28))
* **deps-dev:** Bump org.apache.maven.plugins:maven-compiler-plugin from 3.13.0 to 3.15.0 in /java ([a3f4547](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/a3f45478d1911ebc8070ab9a08bb705275639d99))
* **deps-dev:** Bump org.apache.maven.plugins:maven-gpg-plugin from 3.2.7 to 3.2.8 in /java ([126b9b2](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/126b9b25d8f8d3827d7ee641a8085c8fdc18888d))
* **deps-dev:** Bump org.apache.maven.plugins:maven-gpg-plugin in /java ([e0bc114](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e0bc114f94cb7f51fd168d9fbc6a5f7a5b987af9))
* **deps-dev:** Bump org.apache.maven.plugins:maven-javadoc-plugin ([b261790](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/b261790182dec1eb2fe55e20179467f8e077ed78))
* **deps-dev:** Bump org.apache.maven.plugins:maven-javadoc-plugin from 3.11.2 to 3.12.0 in /java ([bdb2077](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/bdb207741dacf267f66192939fef015754e0f0d2))
* **deps-dev:** Bump org.apache.maven.plugins:maven-source-plugin ([549e41f](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/549e41f6b5b581279d927ae6f9caa84358f2acfa))
* **deps-dev:** Bump org.apache.maven.plugins:maven-source-plugin from 3.3.1 to 3.4.0 in /java ([6f91f9d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/6f91f9d452c0963a787f04581a19ef89c131b728))
* **deps-dev:** Bump org.junit.jupiter:junit-jupiter from 5.11.4 to 5.14.4 in /java ([20dfff7](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/20dfff79616d67c02fba830e780cbbbf7e9425ee))
* **deps-dev:** Bump org.junit.jupiter:junit-jupiter in /java ([2fdbe8e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/2fdbe8e68259796996c7f48ebe01bcdec37c6d18))
* **deps:** Bump com.fasterxml.jackson.core:jackson-databind from 2.18.2 to 2.22.1 in /java ([9967efd](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9967efd1de04f6ca106660635e574c5f379d6445))
* **deps:** Bump com.fasterxml.jackson.core:jackson-databind in /java ([cdb723c](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/cdb723c06bb6c6210dcd7dc367964fb5a2d45256))
* **deps:** Bump org.apache.maven.plugins:maven-surefire-plugin ([ade8f4e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/ade8f4e1236c7a77340f7a55c7768f1e50805996))
* **deps:** Bump org.apache.maven.plugins:maven-surefire-plugin from 3.5.2 to 3.5.6 in /java ([9c9460d](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/9c9460d25a013a2494bd37a8d6b127a7285a6ea6))
* **deps:** Bump org.bouncycastle:bcpkix-jdk18on from 1.80 to 1.85 in /java ([4518370](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/4518370dd6e4d0a383578ca8aeefc0b194cc5ebf))
* **deps:** Bump org.bouncycastle:bcpkix-jdk18on in /java ([e5c4b45](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/e5c4b453bfde1713712eab67d7c6a754771d69b2))
* **node:** type against the Node 20 engines floor, not latest Node ([7aa178e](https://github.com/emindeniz99/apple-purchase-receipt-verifier/commit/7aa178e87d67bc154bcb624815451ad18a34e9be))
