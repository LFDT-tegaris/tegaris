# Tegaris licensing

Tegaris follows the licensing model described in the [project licensing guide](LICENSES/README.md).

- **Code and examples** use the [Apache License 2.0](LICENSE) (`Apache-2.0`). This includes code samples in the documentation.
- **Documentation and community prose** use [Creative Commons Attribution 4.0 International](LICENSES/CC-BY-4.0.txt) (`CC-BY-4.0`).
- **Third-party material** retains its own license and notices. See the [asset and client notices](LICENSES/README.md#bundled-material).

The [Rust workspace](Cargo.toml) sets the license for its member crates. The [Node workspace](package.json) and its packages declare the code license separately from `private: true`, which prevents accidental package publication.

## Attribution

Keep the applicable license texts, copyright notices and attributions with the material. The [provenance record](LICENSES/README.md) identifies the source of the adapted guides, diagrams and examples. The [change log](CHANGELOG.md) records the changes to this distribution.

## Preparing a release

Follow the [contribution guide](CONTRIBUTING.md#dco-sign-off) for sign-offs. Before publishing, check the rights to the contributed material and the notices for the files actually included in the [source distribution](docs/source-distribution.md). Record the review with the [release candidate](RELEASE.md#candidate-record). Keep private evidence and credentials out of the archive.
