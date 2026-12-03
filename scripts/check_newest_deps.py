"""Build the published crates the way a consumer gets them: newest allowed dependencies, no Cargo.lock pins.

CI and releases build with our Cargo.lock, so an upstream release inside our version ranges can break
`cargo add patronus-ark` without any CI run noticing. Run this in a throwaway checkout: it rewrites
Cargo.lock.
"""
import subprocess

COMMANDS = (
    ["cargo", "update"],
    ["cargo", "check", "-p", "patronus-ark-core", "--lib"],
    ["cargo", "check", "-p", "patronus-ark-core", "--lib", "--all-features"],
    ["cargo", "check", "-p", "patronus-ark", "--lib"],
)


def main() -> None:
    for command in COMMANDS:
        print(" ".join(command), flush=True)
        subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
