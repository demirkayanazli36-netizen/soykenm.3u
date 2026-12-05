from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
PLAYLIST = ROOT / "VİP.m3u"

def main():
    print("SOYKEN AUTO REFRESH 1.0")

    if not PLAYLIST.is_file():
        raise FileNotFoundError("Ana M3U dosyasi bulunamadi")

    content = PLAYLIST.read_text(encoding="utf-8-sig")

    if not content.startswith("#EXTM3U"):
        raise ValueError("Gecersiz M3U dosyasi")

    total = len(re.findall(r"^#EXTINF:", content, re.M))

    prison = len(re.findall(
        r'^#EXTINF:.*group-title="Dizi - Prison Break"',
        content, re.M
    ))

    squid = len(re.findall(
        r'^#EXTINF:.*group-title="Dizi - Squid Game"',
        content, re.M
    ))

    print(f"Toplam icerik: {total}")
    print(f"Prison Break: {prison}")
    print(f"Squid Game: {squid}")
    print("M3U okuma testi basarili")
    print("Ana dosya degistirilmedi")

if __name__ == "__main__":
    main()
