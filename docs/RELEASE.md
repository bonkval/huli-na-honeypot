# Release process

1. Run `python -m unittest -v`.
2. Run `build_release.bat` to test and create the GUI executable. When Inno
   Setup is installed in its standard per-user location, the installer is built
   automatically too.
3. Launch the executable and run the built-in listener self-test.
4. Generate and visually inspect a PDF report.
5. If a code-signing certificate is available, set `HULI_NA_CERT_SHA1` to its
   thumbprint and run `sign_release.bat`.
6. If automatic installer compilation was unavailable, compile `installer.iss`
   with Inno Setup.
7. Sign the installer as well, then verify its signature and scan the release.
8. Publish checksums, screenshots, architecture/privacy documents, and release notes.

Code signing cannot be completed without a certificate owned by the publisher.
