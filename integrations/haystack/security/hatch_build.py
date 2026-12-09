"""Put the code the Patronus Haystack packages share into the wheel.

A build from the repository takes it from integrations/haystack/common; a build from the source
distribution finds the copy the source distribution carries under src/.
"""

from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class SharedCodeHook(BuildHookInterface):
    def initialize(self, version, build_data):
        target = self.config["shared"]
        checkout = Path(self.root).parent / "common" / "patronus"
        if checkout.is_dir():
            build_data["force_include"][str(checkout)] = target
        elif not (Path(self.root) / "src" / target).is_dir():
            raise FileNotFoundError(f"the shared code is neither in {checkout} nor in src/{target}")
