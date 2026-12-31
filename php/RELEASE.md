# Release wiring for the PHP port

**The package is the repository root's `composer.json`**, which autoloads
`EminDeniz99\ApplePurchaseReceiptVerifier\` from `php/src/`; Packagist reads a
repository root and nowhere else. Packagist needs no publish job in
`release.yml`: it imports tags on its own once the owner submits the
repository. That submission, and what the root manifest costs, are in
[`BOOTSTRAP.md`](../BOOTSTRAP.md) under "Packagist (PHP)" — that section is
current and this file no longer repeats it.

## The `packagist` job of `post-publish-smoke.yml`

It installs the published package on the floor, PHP 8.2, outside any
checkout. It is the only check of what a consumer actually receives, the
same gap that once shipped two empty npm releases. It is skipped until the
owner has submitted the package to Packagist.

The smoke script must, at minimum, `Verifier::create(new Config())` over
the default CLI transport and verify a genuine Apple-signed receipt: that is
what catches a package that installed but shipped no `php/bin/aprv-install` or
no `php/SHA256SUMS`, an installer that cannot fetch the release's binary,
or a pinned hash that no longer matches the published asset. It is the PHP leg
of the plan's acceptance test 8.

## Pinning the binaries' hashes at release

`php/SHA256SUMS` holds sha256sum's lines for the release's `aprv` binaries,
each path `<tag>/<asset>`; `vendor/bin/aprv-install` refuses any download that
does not match. Because Composer installs the tag's tree, the lines are
committed on the release branch before the tag, by `release-please.yml`'s
`refresh-wasm-copies` job, from the binaries the release will publish:

```bash
(cd "$RUNNER_TEMP/php-sums" && sha256sum "v$version"/*) > "$RUNNER_TEMP/SHA256SUMS"
```

An asset with no line has no pin, so its platform is told to use the server
option. `php/CI-NOTES.md` has the CI wiring, the format the installer accepts,
and why macOS and Windows get no line.
