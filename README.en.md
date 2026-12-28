# OExplore

**Forensic disk image viewer, written in Rust.** OExplore opens a disk image,
a disk or a folder, and shows everything they hold: volumes, deleted files,
unallocated space, the contents of archives, emails and databases, and the
traces left by the operating system and web browsers. The evidence is never
modified.

[![License: LGPL v3 or later](https://img.shields.io/badge/license-LGPL--3.0--or--later-blue.svg)](COPYING.LESSER)
![Rust](https://img.shields.io/badge/Rust-1.97-orange.svg)
[![CI](https://github.com/pi4n6/OExplore/actions/workflows/ci.yml/badge.svg)](https://github.com/pi4n6/OExplore/actions/workflows/ci.yml)
![Platforms: Windows, Linux, macOS](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)

*[Version française](README.md)*

![OExplore: an NTFS image, with the file list, the MFT properties and the hash log](docs/capture.png)

> **Status: version 0.3.0, under development.** OExplore has not yet been
> validated by a laboratory. Before using it in a case, compare its results
> with those of a reference tool (see [Limitations](#limitations)).

> [!WARNING]
> **Disclaimer.** The OExplore software and its creator shall in no event be
> held liable for any damage or error that may result from the use of the
> software. Despite the care taken in making it, it is up to each user to
> check the source code before using it.
>
> This text is shown at OExplore's first launch, and remains available in
> *Help > About OExplore*.

## Contents

- [Why OExplore](#why-oexplore)
- [Features](#features)
- [Forensic safeguards](#forensic-safeguards)
- [Installation](#installation)
- [Usage](#usage)
- [Quality and validation](#quality-and-validation)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)
- [Contributing](#contributing)
- [License](#license)

## Why OExplore

- **One program, nothing to install.** The application itself reads image
  formats, file systems, archives, documents and most videos. ffmpeg and
  libmpv are optional.
- **Offline.** No network requests. Network libraries are banned from the
  dependency tree.
- **Accurate and transparent.** Whatever could not be read is counted and
  reported. Every date states whether it is UTC, local time or of an unknown
  time zone. A file type inferred from the name rather than the content says
  so.
- **Robust against booby-trapped data.** Sizes and counts read from the
  evidence are bounded, arithmetic overflows are checked even in optimized
  builds, and every parser is isolated.
- **Windows, Linux and macOS**, in English (default) or French, light or dark
  theme.

## Features

### Supported media

| Type | Formats |
|---|---|
| Raw images | dd, raw, img, bin; split series (`.001`, `.aa`…) |
| Forensic images | E01 and Ex01 (EnCase, FTK Imager, SMART), with their metadata, their hashes and the checksum of each chunk; AFF4 (physical and logical) |
| Virtual disks | VHD (fixed, dynamic), VHDX, VMDK (sparse, flat, streamOptimized), QCOW2 (v2, v3, zlib, zstd), VDI, DMG (compressed UDIF) |
| Optical media | ISO 9660 (Joliet, Rock Ridge, El Torito), hybrid images |
| Examiner's machine | disk or volume read live, read-only; folder read at low level; folder read in logical mode, through the OS, without downloading online-only files (OneDrive, iCloud) |

### Volumes and file systems

- **MBR**, **GPT** and **APM** partition tables, Windows dynamic disks (LDM);
  leftovers of an earlier partitioning reported.
- **Hidden spaces**: areas outside the partitions, and room left after the end
  of a file system or an ISO, shown as volumes and searched by carving.
- **NTFS**: `$FILE_NAME`, hard links, alternate data streams, `$I30` and MFT
  slack, `$UsnJrnl`, LZNT1 and WOF (CompactOS) compression, owner (SID),
  `$MFTMirr` fallback.
- **FAT12/16/32** and **exFAT**, with reconstruction of fragmented deleted
  files and comparison of the FAT copies.
- **ext2/3/4**: extents, htree, extended attributes, checksums, owner and
  permissions.
- **HFS+** and **APFS**: containers, volumes, decmpfs compression, extended
  attributes (origin of a download, quarantine…).
- Deleted files, orphans and unallocated space, wherever the file system
  allows.

### Encryption

- **FileVault** (APFS): user password or recovery key.
- **LUKS1** and **LUKS2**: passphrase (PBKDF2 or Argon2).
- Encrypted **ZIP** (ZipCrypto, WinZip AES) and **7-Zip** (AES-256) archives.
- A BitLocker volume can be read in **logical mode** once the OS has unlocked
  it.

### File identification

**490 formats** identified by their content, not their extension: Windows,
Linux, macOS, Android, iOS and common formats. An extension that contradicts
the content is flagged, as is a missing expected signature (typical of a file
encrypted by ransomware). The full list, and how each format is recognized,
is in [`SIGNATURES.md`](SIGNATURES.md) (in French).

### Child objects

The contents of containers are listed beneath them in the tree, without
writing anything, at any depth:

- archives and compressed streams: ZIP, 7-Zip, TAR, gzip, bzip2, XZ, LZMA,
  lzip, Zstandard, LZ4, Snappy, LZFSE;
- disk images and virtual disks found in the evidence;
- documents: OLE files (Office 97-2003), OOXML, OpenDocument, PDF, RTF;
- emails: EML, mbox, EMLX, MSG, Outlook **PST** and **OST** mailboxes, with
  their attachments;
- SQLite databases, with **deleted records recovered** (free pages,
  unallocated areas, versions prior to the WAL journal).

### Analyses

- **Installed OS**: Windows (registry, Prefetch, LNK, Jump Lists, ShellBags,
  SRUM, Amcache, event logs, `$LogFile`, `$J`, Recycle Bin, scheduled tasks),
  Linux (accounts, wtmp/btmp, auth.log, shell histories, cron, systemd,
  packages, SSH), macOS (KnowledgeC, quarantine, TCC, LaunchAgents, Wi-Fi,
  FSEvents), Android and iOS (SMS, calls, contacts, WhatsApp). Volumes with
  no OS (USB stick, data disk) are searched for traces of the systems that
  used them.
- **Web browsing**: history, cookies, downloads, cache, favicons, bookmarks,
  open tabs and searches of Chrome, Edge, Brave, Opera, Vivaldi, DuckDuckGo,
  Samsung Internet, Firefox, Tor, Safari and Internet Explorer.
- **Peer-to-peer**: torrents and BitTorrent client resume files, eMule and
  aMule, Kademlia, Shareaza, Ares, LimeWire, DC++.
- **Content search**: index of file text (office documents included), search
  for words, term lists or regular expressions.
- **Hashes**: MD5, SHA-1, SHA-256 of files and of the whole image, compared
  with those stored in the image; imported hash sets (NSRL, files of
  interest).
- **Entropy**: detection of encrypted files.
- **Carving**: structure-based recovery of every format recognized by its
  content, with one validator per format.
  Nothing is repaired or guessed, and every recovered file carries its
  reliability.
- **Icon and logo detection**, to hide them from view.
- **Automatic processing**, chained on opening according to the settings.

### Viewers

- Hex view, text, detailed properties (position in the image, extents, MACB
  dates).
- Images (JPEG, PNG, GIF, BMP, WebP, TIFF, ICO, HEIC, AVIF) and their EXIF
  data; PDF; emails; PE executables.
- **Video thumbnails without ffmpeg**: the `images-cles` crate decodes key
  frames itself, in safe Rust, for H.264, HEVC, MPEG-1/2, MPEG-4 Part 2,
  H.263, DivX 3, WMV 7/8/9, VC-1, VP6, VP8, VP9, AV1, Theora, RealVideo,
  ProRes, DV, Cinepak and MJPEG, in MP4, MOV, Matroska, AVI, MPEG-TS,
  MPEG-PS, FLV, ASF, RealMedia, Ogg, MXF, Dahua… Each frame keeps its
  provenance (track, position, hash).
- Video playback through libmpv, when available.

### Examination workflow

- **Tags** on files and folders (Ctrl+1 to Ctrl+9).
- **Cases** saved and reloaded, under their procedure and case numbers: the
  evidence is checked, then all results are restored.
- **Examination report** in PDF or HTML: the evidence, the processing carried
  out and what was not, the tagged items, with a copy of their files.
- **Export** of selected items, flat or with the folder tree, with a CSV of
  the displayed columns and the SHA-256 of each copy; item lists as CSV or
  bodyfile (The Sleuth Kit, mactime).
- Configurable **time zone** per evidence item and date format.

## Forensic safeguards

- **Read-only.** Evidence and live disks are only opened for reading. Every
  write destination (export, carving, report) is checked: never onto the
  evidence, never onto the examined medium, symbolic and hard links included.
- **Nothing is overwritten.** An existing exported file or manifest is kept;
  the copy gets another name.
- **No invented bytes.** An incomplete read (truncated image, unreadable
  sector, missing segment) is reported in the log, the manifest and the
  hashes.
- **Sandboxed external tools.** ffmpeg, ffprobe and players get allowlists of
  protocols and formats, drop administrator rights on Linux and macOS, and
  are sandboxed: Landlock and seccomp on Linux, `sandbox-exec` on macOS, Job
  Object on Windows. **Strict mode** disables them all.
- **Secrets.** Passwords are neither logged nor written; they are wiped from
  memory after use.
- **Traceable version.** The version and commit appear in "About", manifests,
  reports and `oexplore-cli --version`.

## Installation

### Download

Each published version provides, under
[Releases](https://github.com/pi4n6/OExplore/releases), one archive per
system:

| System | File | Executables |
|---|---|---|
| Windows 10 or 11, x86-64 | `OExplore-<version>-windows-x86_64.zip` | `oexplore.exe`, `oexplore-cli.exe`, `oexplore-carve.exe` |
| macOS 11 or later, Apple Silicon and Intel | `OExplore-<version>-macos.zip` | `OExplore.app`, `oexplore-cli`, `oexplore-carve` |
| Linux x86-64, glibc 2.35 or later (Ubuntu 22.04, Debian 12 and later) | `OExplore-<version>-linux-x86_64.tar.gz` | `oexplore`, `oexplore-cli`, `oexplore-carve` |

Each archive also holds the licenses, the third-party notices
(`THIRD-PARTY-LICENSES.txt`) and a build record (`COMPILATION.txt`: commit,
Rust version, hashes of the executables). Extract it anywhere, for example on
an examiner's drive: nothing is installed.

The executables are not signed by a recognized publisher (that signature is
paid for). On first launch:

- **Windows**: SmartScreen shows "Windows protected your PC". Click *More
  info*, then *Run anyway*.
- **macOS**: the system first refuses to open the application. Open *System
  Settings > Privacy & Security*, then click *Open Anyway*. Up to macOS 14,
  right-clicking the application and choosing *Open* is enough. From the
  command line: `xattr -dr com.apple.quarantine OExplore.app`.
- **Linux**: `tar xzf OExplore-<version>-linux-x86_64.tar.gz`, then
  `./oexplore`. The interface needs the usual desktop graphics libraries
  (libxkbcommon, Wayland or X11, OpenGL).

### Verifying a download

Before trusting an examination tool, check that it comes from this
repository. Each version publishes `SHA256SUMS.txt`, the hashes of its
archives, and a signed provenance attestation: which workflow produced the
archive, and from which commit.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing      # Linux
shasum -a 256 OExplore-<version>-macos.zip        # macOS, to compare
gh attestation verify OExplore-<version>-linux-x86_64.tar.gz -R pi4n6/OExplore
```

On Windows: `Get-FileHash OExplore-<version>-windows-x86_64.zip` in
PowerShell, to compare with `SHA256SUMS.txt`. The last command needs
[GitHub CLI](https://cli.github.com).

The Linux executables are reproducible: rebuilt from the same commit, in the
same environment (`ubuntu:22.04` container, Rust from `rust-toolchain.toml`),
they give the hashes recorded in `COMPILATION.txt`. The steps are at the end
of that file.

### Building from source

Requirements:

- [Rust](https://rustup.rs), installed with rustup. The version used,
  Rust 1.97, is pinned in `rust-toolchain.toml`: rustup downloads it
  automatically on the first build.
- Linux: the GUI development libraries.

  ```sh
  sudo apt install libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev \
      libxrandr-dev libxi-dev libgl1-mesa-dev
  ```

- Windows: the Visual Studio C++ build tools (MSVC).
- macOS: the Xcode command line tools.

Build:

```sh
git clone https://github.com/pi4n6/OExplore.git
cd OExplore
cargo build --release --locked
```

The executables are in `target/release/`:

| Executable | Purpose |
|---|---|
| `oexplore` | the application |
| `oexplore-cli` | command-line engine (summary, listing, extraction, search, hashes, OS analysis) |
| `oexplore-carve` | command-line carving, with a manifest |

### Optional tools

Put **ffmpeg** and **libmpv** on the examiner's machine, or set their location
in *Settings > Preferences… > External tools*. OExplore works without them:
only video playback and thumbnails of formats that `images-cles` does not
decode are missing.

## Usage

### Application

```sh
oexplore                  # opens the interface
oexplore image.E01        # opens an image directly
```

1. *File > Open image…* (or a disk of the machine, or a folder). Reading
   a disk live requires administrator rights.
2. Run the tasks of the *Processing* menu: type identification, child object
   extraction, indexing, OS analysis, web browsing, hashes, carving… Or set
   up *automatic processing*.
3. Filter, browse, tag, then export or produce the examination report.

The manual is built into the application (*Help > Manual*). The language is
changed in *Help > Language*.

### Command line

```sh
oexplore-cli image.E01                    # volumes of the image
oexplore-cli image.E01 ls 2               # tree of volume 2
oexplore-cli image.E01 cat 2 /path/file > file
oexplore-cli image.E01 grep 2 "word"      # content search
oexplore-cli image.E01 hash               # hashes, compared with stored ones
oexplore-cli image.E01 os                 # analysis of installed systems
oexplore-cli image.dd usn 2               # USN journal of volume 2
oexplore-cli --enfants image.E01 ls 2     # with the contents of archives
printf 'passphrase' | oexplore-cli --mdp - luks.img ls   # LUKS volume
oexplore-cli devices                      # disks of the machine
oexplore-cli formats                      # recognized formats (Markdown)
oexplore-carve image.dd 2 folder/         # carve volume 2, with a manifest
```

The command-line tools speak French. Exit codes: 0 everything complete;
2 usage or destination refused; 3 incomplete read; 4 hashes differ from the
stored ones.

## Quality and validation

- **806 tests**, many of them on disk images and videos made with reference
  tools (mkntfs, mke2fs, mtools, cryptsetup, qemu-img, genisoimage, xorriso,
  ffmpeg, x264, JM…), whose expected values were taken from The Sleuth Kit,
  ntfs-3g, qemu-img or ffmpeg. The scripts that make them are in
  `crates/*/tests/fixtures/fabrication/`.
- **Robustness**: images and containers randomly altered on every CI run
  (replayable seed); eight **fuzzing** targets (`fuzz/`).
- **Continuous integration** on Linux, Windows and macOS: build, tests,
  warning-free clippy.
- **Supply chain**: `cargo deny` (RustSec advisories, licenses, sources),
  `cargo vet`, software bill of materials (CycloneDX SBOM), verified
  reproducible build.
- The video decoders are compared frame by frame with the reference decoders
  (ffmpeg, libdav1d, HM, JM).

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
outils/dependances.sh   # cargo deny, one system at a time
cargo +nightly fuzz run systemes_de_fichiers   # cargo install cargo-fuzz
```

## Limitations

- **Not supported**: L01, Lx01, AD1 and pre-AFF4 AFF images (refused, with what
  to do instead), volume shadow copies (VSS), BitLocker unlocking (logical mode
  only), UDF traversal (recognized only), LVM, RAID, XFS, Btrfs, ReFS, F2FS,
  jbd2 journal, ESE log replay. In archives, Deflate64 (ZIP and 7-Zip)
  and PPMd (ZIP) are not decompressed: the files concerned are listed, and the
  archive is flagged.
- **Linux**: the interface cannot be read by screen readers (Orca). The module
  that allowed it gave every program of the session access to the displayed
  text; it is still present on Windows and macOS.
- **Windows and macOS**: development and testing happen mostly on Linux. On
  Windows and macOS, continuous integration builds OExplore and runs its
  tests.
- **Validation**: OExplore has not been evaluated by an accredited
  laboratory. As with any tool, validating it within your own framework
  (ISO/IEC 17025, internal procedures) is your responsibility.
- A booby-trapped PST file can still crash the application, through a defect
  in Microsoft's original library (`outlook-pst`): for three value types, it
  allocates memory based on a count read from the file.

## Repository layout

```
crates/
  engine/        engine: sources, volumes, file systems, signatures,
                 containers, analyses; oexplore-cli, oexplore-carve
  app/           application (egui): interface, viewers, reports
  images-cles/   video key frames, decoded in safe Rust
fuzz/            fuzzing targets (cargo-fuzz)
supply-chain/    dependency reviews (cargo vet)
outils/          reproducible build, release packaging
.github/         continuous integration, release publishing
docs/            screenshot
SIGNATURES.md    formats recognized by signature
rust-toolchain.toml  Rust version used
about.toml       third-party license notices (cargo about)
```

## Contributing

Contributions are welcome: see [`CONTRIBUTING.md`](CONTRIBUTING.md). Code,
comments and documentation are in French; issues may be written in English.

Report security vulnerabilities privately: see [`SECURITY.md`](SECURITY.md).
Never attach real evidence to an issue.

## License

Copyright © 2026 pi4n6.

OExplore is free software, under the **GNU LGPL version 3 or later**
(`LGPL-3.0-or-later`): see [`COPYING.LESSER`](COPYING.LESSER) and
[`COPYING`](COPYING). It comes with no warranty.

Several video decoders are written after [FFmpeg](https://ffmpeg.org) (LGPL
2.1 or later). Third-party components and their licenses are listed in
[`NOTICE.md`](NOTICE.md) and
[`crates/images-cles/NOTICE.md`](crates/images-cles/NOTICE.md).

## Author

OExplore is created by pi4n6, with the help of the Claude AI (Anthropic).
