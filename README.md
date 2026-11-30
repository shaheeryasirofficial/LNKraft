# LNKraft

LNK payload crafter for Windows shortcut-based initial access and execution.  
Developed by Maverick | Inspired by NorthSec 2026

---

## Requirements

- Python 3.8+
- No external dependencies

---

## Usage

```
python3 LNKraft.py
```

An interactive menu walks you through technique selection and input collection. The tool writes a `.lnk` file to disk.

---

## Techniques

### 1  Spoof EXE / Show Args / Enable Target

The IDList points to the real executable. A right-to-left override character (`U+202E`) is appended to the fake display path, which causes Windows Explorer to visually reverse the characters that follow  making the filename appear to end in a benign extension (e.g. `.pdf`) while the actual target runs a different binary. ExtraData carries the fake path in both its ANSI and UTF-16LE slots.

Arguments remain visible in the Properties dialog. The Target field is active.

**Binary layout:**
```
ShellLinkHeader  → HasLinkTargetIDList | HasArguments | HasIconLocation | IsUnicode | HasExpString
LinkTargetIDList → real target path
StringData       → arguments, icon path
ExtraData        → fake display path (ANSI + UTF-16LE)
```

---

### 2  Real EXE / Hide Args / Disable Target

The IDList points to the real executable. Arguments are written to StringData normally. ExtraData ANSI and UTF-16LE slots are zeroed out, which disables the Target and Arguments fields in the Properties dialog  the user cannot inspect the command.

**Binary layout:**
```
ShellLinkHeader  → HasLinkTargetIDList | HasWorkingDir | HasArguments | HasIconLocation | IsUnicode | HasExpString
LinkTargetIDList → real target path
StringData       → working dir, arguments, icon path
ExtraData        → zeroed (260-byte ANSI + 520-byte UTF-16LE)
```

---

### 3  Spoof EXE / Overflow Args / Disable Target

The IDList contains a 1000-character filename which overflows the visible arguments field in Properties. The real target is supplied via `LinkInfo` using a `CommonNetworkRelativeLink` structure rather than the IDList. ExtraData carries the fake display path.

Does not work on Windows 11 24H2 and later.

**Binary layout:**
```
ShellLinkHeader  → HasLinkTargetIDList | HasLinkInfo | HasArguments | HasIconLocation | IsUnicode | HasExpString
LinkTargetIDList → oversized filename (1000-char overflow)
LinkInfo         → CommonNetworkRelativeLink → real target
StringData       → arguments, icon path
ExtraData        → fake display path (ANSI + UTF-16LE)
```

---

### 4  Spoof EXE / Hide Args / Disable Target

The IDList resolves through the fake path rather than the real target. ExtraData ANSI slot carries the real executable path; the UTF-16LE slot is left empty. When Windows resolves the shortcut, the ANSI slot redirects execution. The Target and Arguments fields in Properties are disabled.

**Binary layout:**
```
ShellLinkHeader  → HasLinkTargetIDList | HasArguments | HasIconLocation | HasExpString
LinkTargetIDList → fake path
StringData       → working dir, arguments, icon path (ANSI-encoded)
ExtraData        → real target (ANSI slot only, UTF-16LE empty)
```

---

### 5  CVE-2025-9491

No IDList is present. The Arguments StringData field is prefixed with 256 bytes of `\x0A\x0D` padding (128 repetitions). This padding causes Windows to skip rendering the arguments in the Properties dialog, so only the executable path is shown. The real command follows after the padding.

**Binary layout:**
```
ShellLinkHeader  → HasArguments | HasIconLocation | HasExpString
(no IDList)
StringData       → 256-byte \x0A\x0D padding + real command, icon path (ANSI-encoded)
ExtraData        → real target path (ANSI + UTF-16LE)
```

---

### 6  Spoof EXE / RunDLL / Disable Target

Uses the Control Panel IDList structure. The third ItemID carries a CPL-style entry containing the target DLL path encoded in UTF-16LE. When the shortcut is opened, Windows passes the path to `rundll32` or the CPL host process. The Target field in Properties is disabled.

**Binary layout:**
```
ShellLinkHeader  → HasLinkTargetIDList | HasIconLocation | EnableTargetMetadata
LinkTargetIDList → CONTROL_PANEL ItemID + CPL descriptor ItemID + payload ItemID (UTF-16LE DLL path)
StringData       → icon path (ANSI-encoded)
```

---

## LNK Binary Structure Reference

| Section | Description |
|---|---|
| `ShellLinkHeader` | 76-byte fixed header. Contains `LinkFlags`, `FileAttributes`, `ShowCommand`, and `LinkCLSID` (`{00021401-0000-0000-C000-000000000046}`). |
| `LinkTargetIDList` | Variable-length list of `ItemID` entries representing a filesystem path. Terminated with a 2-byte null. Present when `HasLinkTargetIDList` is set. |
| `LinkInfo` | Volume and path information. Used in technique 3 to supply the real target via `CommonNetworkRelativeLink`. |
| `StringData` | Sequence of counted Unicode or ANSI strings: `WorkingDir`, `Arguments`, `IconLocation`. Presence controlled by `LinkFlags`. |
| `ExtraData` | Block of type `0xA0000001`, size `0x314`. Contains a 260-byte ANSI path slot and a 520-byte UTF-16LE path slot. Used to pass a fake or real path to the shell resolver. |

The `LinkCLSID` value is fixed across all LNK files and identifies the shell link class.

---

## OPSEC Notes

- The default icon (`msedge.exe`, index 11) mimics a browser shortcut. Swap it for an icon that fits your pretext.
- Filename and icon together carry more weight than the technique alone  a file named `invoice.lnk` with a PDF icon is more convincing than the reverse.
- Technique 3 (overflow) is broken on Windows 11 24H2+. Test your target OS before use.
- Technique 6 (Control Panel / DLL) may trigger Defender heuristics depending on the DLL. Stage from a path that blends in.
- None of these bypass mark-of-the-web enforcement. Delivery method (email attachment, ISO, ZIP with password) matters.
- LNK files downloaded directly from the internet trigger MOTW on the shortcut itself; wrapping in an ISO or VHD strips it.

---

## Disclaimer

This tool is intended for authorised red team engagements, security research, and lab environments. Use against systems without explicit written permission is illegal. The author accepts no liability for misuse.
