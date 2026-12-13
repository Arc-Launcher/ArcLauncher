<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="/program_info/org.prismlauncher.PrismLauncher.logo-darkmode.svg">
  <source media="(prefers-color-scheme: light)" srcset="/program_info/org.prismlauncher.PrismLauncher.logo.svg">
  <img alt="Arc Launcher" src="/program_info/org.prismlauncher.PrismLauncher.logo.svg" width="40%">
</picture>
</p>

<h1 align="center">Arc Launcher</h1>

<p align="center">
  Arc Launcher is a custom Minecraft launcher for managing multiple isolated installations, modpacks, and mods with built-in per-instance sandboxing.<br />
  <br />Arc Launcher is an independent <b>fork</b> of Prism Launcher (itself a fork of MultiMC) and is <b>not</b> endorsed by or affiliated with either project.
</p>

## Features

- **Instance Management:** Create, organize, and launch multiple isolated Minecraft installations with different versions and mod loaders (Fabric, Forge, NeoForge, Quilt, LiteLoader).
- **Per-Instance Sandboxing:** Built-in OS-level sandboxing configurable per instance directly from the instance window (**Sandboxing** tab under **Mods**), with no administrator privileges required:
  - **Windows:** Windows AppContainer isolation with isolated `AppData`, `Home`, and `Temp` folders.
  - **Linux:** Bubblewrap (`bwrap`) user, mount, and PID namespace isolation.
  - **macOS:** Seatbelt (`sandbox-exec`) filesystem and optional network isolation.
- **Mod & Content Management:** Manage mods, resource packs, shader packs, data packs, worlds, and servers from one place.
- **Clean Interface:** Streamlined main window without external news feeds or auto-updater clutter.

## Installation

### Windows

- Download and run **`ArcLauncher-Setup.exe`** (installs per-user to `%LOCALAPPDATA%\Programs\ArcLauncher`, no administrator privileges required).
- Alternatively, run the portable `arclauncher.exe` directly from the `install/` directory.

### Linux & macOS

Build from source using the instructions below. On Linux, install the `bubblewrap` package if you want to use per-instance sandboxing.

## Building from Source

### Requirements

- CMake 3.22+ and Ninja
- C++17 compiler (MSVC 2022 on Windows, GCC/Clang on Linux, Apple Clang on macOS)
- Qt 6 (Core, Gui, Widgets, Network, NetworkAuth, Xml, Concurrent, OpenGL, Svg)
- Java JDK (for compiling the small launcher JAR)

### Build Steps

```bash
cmake -B build -G "Ninja Multi-Config"
cmake --build build --config Release --target PrismLauncher PrismLauncher_filelink
```

The built executables (`arclauncher` and `arclauncher_filelink`) are placed in `build/Release/`.

## Issues & Feedback

If you encounter a bug or want to suggest a feature for Arc Launcher, please open an issue in this repository.

## License

All launcher code is licensed under the **GPL-3.0-only** license. See [LICENSE](LICENSE) for details.
