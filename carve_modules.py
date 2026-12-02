# carve_modules.py
# Tahap 2-7: plugin carving modul kernel tersembunyi (Linux).
# Struktur mengikuti panduan "How to Write a Simple Plugin" dan plugin Linux
# yang sudah ada di Volatility 3 (diuji terhadap versi 2.28.3).
#
# Alur:
#   Tahap 3  get_module_bounds()   -> rentang [min, max] alokasi modul
#   Tahap 4  get_known_modules()   -> himpunan dikenal (linux.lsmod)
#   Tahap 5  scan_candidates()     -> sisir rentang, pra-filter mkobj.mod == alamat sendiri
#   Tahap 6  validate_candidate()  -> aturan penyaring kandidat palsu
#   Tahap 7  _generator()          -> tersembunyi = valid - dikenal, lalu tabel keluaran
import logging
import re
import struct
from typing import Dict, List, Optional, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import lsmod

vollog = logging.getLogger(__name__)

# Ukuran potongan baca saat menyisir memori (kelipatan ukuran pointer).
CHUNK_SIZE = 0x100000

# MODULE_NAME_LEN = 64 - sizeof(unsigned long) pada x86_64 -> maksimal 55 karakter + NUL.
NAMA_MODUL_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,55}$")

# enum module_state: LIVE=0, COMING=1, GOING=2, UNFORMED=3
STATE_VALID = {0, 1, 2, 3}

# list_del() menulis nilai racun ini ke list_head. Modul yang di-unlink
# (ciri khas rootkit) biasanya membawa nilai ini, jadi tetap dianggap wajar.
LIST_POISON = {0xDEAD000000000100, 0xDEAD000000000122}


# ---------------------------------------------------------------------------
# Fungsi murni (tanpa ketergantungan Volatility) agar mudah diuji terpisah.
# ---------------------------------------------------------------------------
def _scan_words(data: bytes, base: int, off_mod: int, ptr_size: int) -> List[int]:
    """Pra-filter Tahap 5.

    Pada struct module, field mkobj.mod menunjuk ke awal struct module itu
    sendiri. Jika kata pada alamat `a` bernilai (a - off_mod), maka `a - off_mod`
    adalah kandidat awal struct module. Menyisir per kata pointer berarti
    tidak ada asumsi perataan (alignment) struct module.
    """
    jumlah = len(data) // ptr_size
    if jumlah == 0:
        return []
    fmt = "<%d%s" % (jumlah, "Q" if ptr_size == 8 else "I")
    kata = struct.unpack(fmt, data[: jumlah * ptr_size])
    delta = base - off_mod
    return [w for i, w in enumerate(kata) if w == delta + i * ptr_size]


def _nama_valid(nama: str) -> bool:
    """Aturan validator: nama modul harus ASCII terbaca dan tidak kosong."""
    return bool(NAMA_MODUL_RE.match(nama))


class CarveModules(plugins.PluginInterface):
    """Carving modul kernel tersembunyi: sisir rentang alokasi modul, lalu
    kurangi dengan daftar modul yang dikenal (linux.lsmod)."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 2, 1)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=constants.architectures.LINUX_ARCHS,
            ),
            requirements.VersionRequirement(
                name="lsmod", component=lsmod.Lsmod, version=(2, 0, 0)
            ),
            requirements.BooleanRequirement(
                name="show_all",
                description=(
                    "Tampilkan juga modul dikenal, status pemindaian tiap modul, "
                    "dan rentang alokasi (untuk verifikasi Tahap 3-5)"
                ),
                default=False,
                optional=True,
            ),
        ]

    # ------------------------------------------------------------------
    # Tahap 3: penentu batas
    # ------------------------------------------------------------------
    @classmethod
    def get_module_bounds(
        cls, context: interfaces.context.ContextInterface, kernel_name: str
    ) -> Tuple[int, int]:
        """Baca batas alokasi modul sesuai versi kernel.

        - kernel >= 5.19 : struct mod_tree_root `mod_tree` (addr_min, addr_max);
                           pada >= 6.4 juga `mod_data_tree` bila ada.
        - 2.6.27 .. 5.18 : variabel `module_addr_min` dan `module_addr_max`.

        Rentang hanya membesar saat modul dimuat dan tidak menyusut saat modul
        dilepas, sehingga modul yang di-unlink dari daftar tetap berada di dalamnya.
        """
        kernel = context.modules[kernel_name]
        pasangan: List[Tuple[int, int]] = []

        for nama in ("mod_tree", "mod_data_tree"):
            if not kernel.has_symbol(nama):
                continue
            try:
                tree = kernel.object_from_symbol(nama)
                pasangan.append((int(tree.addr_min), int(tree.addr_max)))
            except (AttributeError, exceptions.VolatilityException) as exc:
                vollog.debug("Simbol %s tidak terbaca: %s", nama, exc)

        if not pasangan and kernel.has_symbol("module_addr_min"):
            try:
                pasangan.append(
                    (
                        int(kernel.object_from_symbol("module_addr_min")),
                        int(kernel.object_from_symbol("module_addr_max")),
                    )
                )
            except (AttributeError, exceptions.VolatilityException) as exc:
                vollog.debug("module_addr_min/max tidak terbaca: %s", exc)

        # Nilai awal addr_min adalah -1UL (belum ada modul) sehingga min > max.
        pasangan = [(lo, hi) for lo, hi in pasangan if lo <= hi]
        if not pasangan:
            raise exceptions.VolatilityException(
                "Batas alokasi modul tidak ditemukan: simbol mod_tree / "
                "module_addr_min tidak ada atau belum terinisialisasi pada kernel ini."
            )

        lo = min(p[0] for p in pasangan)
        hi = max(p[1] for p in pasangan)
        vollog.info("Rentang alokasi modul: [0x%x, 0x%x]", lo, hi)
        return lo, hi

    # ------------------------------------------------------------------
    # Tahap 4: himpunan dikenal
    # ------------------------------------------------------------------
    @classmethod
    def get_known_modules(
        cls, context: interfaces.context.ContextInterface, kernel_name: str
    ) -> Dict[int, str]:
        """Alamat struct module dari daftar modul kernel (sama dengan linux.lsmod)."""
        dikenal: Dict[int, str] = {}
        for mod in lsmod.Lsmod.list_modules(context, kernel_name):
            dikenal[int(mod.vol.offset)] = cls._baca_nama(mod)
        vollog.info("Himpunan dikenal: %d modul", len(dikenal))
        return dikenal

    # ------------------------------------------------------------------
    # Tahap 5: pemindai dan pra-filter
    # ------------------------------------------------------------------
    @classmethod
    def scan_candidates(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_name: str,
        lo: int,
        hi: int,
    ) -> Set[int]:
        """Sisir [lo, hi), hanya halaman yang terpetakan, cari mkobj.mod == alamat sendiri."""
        kernel = context.modules[kernel_name]
        layer = context.layers[kernel.layer_name]

        ptr_size = kernel.get_type("pointer").size
        off_mod = kernel.get_type("module").relative_child_offset(
            "mkobj"
        ) + kernel.get_type("module_kobject").relative_child_offset("mod")

        kandidat: Set[int] = set()
        for offset, ukuran, _, _, _ in layer.mapping(
            lo, (hi - lo) + ptr_size, ignore_errors=True
        ):
            pos, akhir = offset, offset + ukuran
            while pos < akhir:
                n = min(CHUNK_SIZE, akhir - pos)
                n -= n % ptr_size
                if n <= 0:
                    break
                try:
                    data = layer.read(pos, n, pad=True)
                except exceptions.InvalidAddressException:
                    pos += n
                    continue
                for alamat in _scan_words(data, pos, off_mod, ptr_size):
                    if lo <= alamat < hi:
                        kandidat.add(alamat)
                pos += n

        vollog.info("Kandidat lolos pra-filter: %d", len(kandidat))
        return kandidat

    # ------------------------------------------------------------------
    # Tahap 6: validator
    # ------------------------------------------------------------------
    @staticmethod
    def _baca_nama(mod) -> str:
        return mod.name.cast("string", max_length=mod.name.vol.count, errors="replace")

    @staticmethod
    def _wilayah_inti(mod) -> Optional[List[Tuple[int, int]]]:
        """Wilayah memori tempat struct module berada, sesuai versi kernel.
        None bila tata letak tidak dikenali (aturan dilewati)."""
        if mod.has_member("mem"):  # kernel >= 6.4
            wilayah = []
            for r in mod.mem:
                base, size = int(r.base), int(r.size)
                if size:
                    wilayah.append((base, base + size))
            return wilayah
        if mod.has_member("core_layout"):  # 4.5 <= kernel < 6.4
            base = int(mod.core_layout.base)
            return [(base, base + int(mod.core_layout.size))]
        if mod.has_member("module_core"):  # kernel < 4.5
            base = int(mod.module_core)
            return [(base, base + int(mod.core_size))]
        return None

    @classmethod
    def validate_candidate(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_name: str,
        alamat: int,
    ) -> Tuple[bool, str, str]:
        """Kembalikan (lolos, alasan, nama). Alasan berisi aturan yang gagal."""
        kernel = context.modules[kernel_name]
        layer = context.layers[kernel.layer_name]
        try:
            mod = context.object(
                kernel.symbol_table_name + constants.BANG + "module",
                kernel.layer_name,
                alamat,
            )

            # Aturan 1: state termasuk enum module_state.
            if int(mod.state) not in STATE_VALID:
                return False, "state di luar enum module_state", ""

            # Aturan 2: nama ASCII terbaca, panjang wajar.
            nama = cls._baca_nama(mod)
            if not _nama_valid(nama):
                return False, "nama tidak valid", nama

            # Aturan 3: mkobj.mod menunjuk ke diri sendiri (sekaligus pra-filter).
            if int(mod.mkobj.mod) != alamat:
                return False, "mkobj.mod bukan alamat sendiri", nama

            # Aturan 4: list_head berisi pointer terpetakan, NULL, atau nilai racun
            # hasil list_del (modul yang sengaja di-unlink).
            for ujung in (int(mod.list.next), int(mod.list.prev)):
                if ujung and ujung not in LIST_POISON and not layer.is_valid(ujung):
                    return False, "pointer list tidak valid", nama

            # Aturan 5: struct module berada di dalam wilayah memori modul itu sendiri.
            wilayah = cls._wilayah_inti(mod)
            if wilayah is not None and not any(a <= alamat < b for a, b in wilayah):
                return False, "alamat di luar wilayah inti modul", nama

            return True, "", nama
        except (
            exceptions.InvalidAddressException,
            AttributeError,
            ValueError,
            exceptions.VolatilityException,
        ) as exc:
            return False, "struktur tidak terbaca: %s" % exc, ""

    # ------------------------------------------------------------------
    # Tahap 7: penggabungan dan pelaporan
    # ------------------------------------------------------------------
    def _generator(self):
        kernel_name = self.config["kernel"]
        tampil_semua = self.config.get("show_all", False)

        lo, hi = self.get_module_bounds(self.context, kernel_name)
        dikenal = self.get_known_modules(self.context, kernel_name)
        kandidat = self.scan_candidates(self.context, kernel_name, lo, hi)

        valid: Dict[int, str] = {}
        for alamat in sorted(kandidat):
            lolos, alasan, nama = self.validate_candidate(
                self.context, kernel_name, alamat
            )
            if lolos:
                valid[alamat] = nama
            else:
                vollog.debug("Kandidat 0x%x ditolak: %s", alamat, alasan)
        vollog.info("Kandidat lolos validator: %d", len(valid))

        tersembunyi = sorted(set(valid) - set(dikenal))
        vollog.info("Modul tersembunyi: %d", len(tersembunyi))

        if tampil_semua:
            yield (
                0,
                (
                    format_hints.Hex(lo),
                    "<rentang alokasi modul>",
                    "0x%x - 0x%x" % (lo, hi),
                ),
            )
            for alamat, nama in sorted(dikenal.items()):
                if alamat in valid:
                    status = "dikenal (lsmod), terpindai"
                elif alamat in kandidat:
                    status = "dikenal (lsmod), DITOLAK validator"
                else:
                    status = "dikenal (lsmod), TIDAK terpindai"
                yield (0, (format_hints.Hex(alamat), nama, status))

        for alamat in tersembunyi:
            yield (0, (format_hints.Hex(alamat), valid[alamat], "TERSEMBUNYI"))

    def run(self):
        return renderers.TreeGrid(
            [
                ("Offset", format_hints.Hex),
                ("Nama", str),
                ("Status", str),
            ],
            self._generator(),
        )
