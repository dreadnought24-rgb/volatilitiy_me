# carve_modules.py
# Tahap 2: kerangka plugin. Belum ada logika carving.
# Struktur mengikuti panduan "How to Write a Simple Plugin" dan plugin Linux
# yang sudah ada di Volatility 3 (diuji terhadap versi 2.28.3).
import logging
from typing import List

from volatility3.framework import constants, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.renderers import format_hints

vollog = logging.getLogger(__name__)


class CarveModules(plugins.PluginInterface):
    """Carving modul kernel tersembunyi (kerangka Tahap 2, belum ada logika)."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=constants.architectures.LINUX_ARCHS,
            ),
        ]

    def _generator(self):
        # Tahap 2: sengaja tidak menghasilkan baris apa pun.
        # Logika carving ditambahkan bertahap pada Tahap 3 sampai 7.
        yield from ()

    def run(self):
        return renderers.TreeGrid(
            [
                ("Offset", format_hints.Hex),
                ("Nama", str),
                ("Status", str),
            ],
            self._generator(),
        )
