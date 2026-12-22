# Pilot agent enclave: Tinfoil configuration

The configuration of Pilot's agent enclave on [Tinfoil Containers](https://docs.tinfoil.sh/containers/overview): the
container that runs each owner's assistant in a confidential VM (AMD SEV-SNP). It is a separate enclave from the
connector, with its own image, measurement and keys; it reads only conversations the owner has shared with it, and
can be cut off by the owner at any time.

`tinfoil-config.yml` is measured; secrets are named, never stored. Releases are made by the **Tinfoil Release**
workflow (Tinfoil's template, unchanged), which publishes each release's measurement as a Sigstore attestation.
Verify a release with `gh attestation verify` as Tinfoil documents. The image is private and its source is not published yet, so
this shows that one known image runs, not what is in it.
