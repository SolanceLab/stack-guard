# Limits

[← back to the README](../README.md)

"Pushed" means as your computer last fetched it: the daily check never fetches, so newer pushes are not seen, and the last fetch date does not prove that the default branch itself was refreshed. What you deployed without pushing is not in the pushed branch. Daily checks set up on Windows before this change, or on any system before 1.8.1, read folders until set up again. Worktree and branch handling is untested on Windows. When the pushed copy of a lockfile cannot be read (a link, a Git LFS pointer, or too large), it is listed as not checked and the folder's findings for it appear only under the local-copy list, without an alert. Committed secrets are still checked in the folder as it is, not in the pushed branch.

Not covered: container image scanning, GitHub Actions pinning, package signatures/provenance, full secret scanning of every file and of git history contents (it checks the usual secret files: .mcp.json, .env, keys, .npmrc), traffic analysis beyond what your host's own logs hold, and Maven/Gradle/NuGet without lockfiles. macOS and Linux are fully supported; Windows works on a best-effort basis and the report lists what it skipped. On Windows the daily watch writes the report and sends the webhook; it shows no desktop pop-up.
