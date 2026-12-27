# Windows code signing (SignPath Foundation)

CDPInterceptor's Windows executable is Authenticode-signed through
[SignPath Foundation](https://signpath.org/), which provides free code
signing for open-source projects. Free code signing provided by
SignPath.io, certificate by SignPath Foundation.

Why: an unsigned executable has no publisher reputation, so Windows
SmartScreen and corporate antivirus agents (for example Trend Micro
Apex One's "Newly Encountered Program" policy) block it even though it
is built from this public repository. Signing gives the binary a known,
verified publisher.

## How it works

1. The release workflow builds `cdp-interceptor.exe` on a GitHub-hosted
   Windows runner and uploads it as a workflow artifact.
2. The `sign-windows` job submits that exact artifact to SignPath with
   `signpath/github-action-submit-signing-request`.
3. A named human approver approves the signing request in SignPath.
   Nothing is signed without that approval.
4. The job downloads the signed executable, verifies the Authenticode
   signature with `Get-AuthenticodeSignature`, repackages the Windows
   archive with a fresh SHA256 checksum, and only that signed archive
   is published. If signing fails, the release is blocked rather than
   shipping unsigned by accident.

Until SignPath is configured (the `SIGNPATH_ORGANIZATION_ID` repository
variable is unset), the signing job is skipped and releases ship
unsigned, as v0.3.0 did.

## One-time setup checklist (maintainer)

1. Apply for the free open-source plan at <https://signpath.org/apply>
   with this repository's URL. Requirements we already meet:
   OSI-approved licence (Apache-2.0), public repository, automated
   GitHub Actions builds, and a prior release. Enable MFA on GitHub
   and SignPath.
2. Install the SignPath GitHub App and allow access to this repository.
3. In SignPath, link the predefined **GitHub.com** trusted build
   system to the project.
4. Create the artifact configuration: root element `<zip-file>`
   containing `cdp-interceptor.exe` with an `<authenticode-sign/>`
   element. Note its slug.
5. Create a signing policy (for example `release-signing`) with a
   named approver.
6. Create a least-privilege CI user with submitter permission and an
   API token for it.
7. In this repository's **Settings → Secrets and variables → Actions**:
   - Secret: `SIGNPATH_API_TOKEN`
   - Variables: `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`,
     `SIGNPATH_SIGNING_POLICY_SLUG`,
     `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG`

   Never commit the token or paste it into chat, issues, or code.
8. Run the Release workflow manually with a test tag and approve the
   signing request in SignPath when prompted. Verify the published
   executable: right-click → Properties → Digital Signatures, or
   `Get-AuthenticodeSignature .\cdp-interceptor.exe` in PowerShell.
   The publisher shows as SignPath Foundation.

## Code signing policy

- Only binaries built by this repository's release workflow from tagged
  source are signed.
- Every signing request requires approval by the named approver.
- The signing key never leaves SignPath's HSM; this repository only
  holds a submitter API token as a GitHub Actions secret.
