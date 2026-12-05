from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
PLAYLIST = ROOT / "VİP.m3u"

def episode_key(title):
    match = re.fullmatch(
        r"(.+?)\s+(\d+)\.?\s*Sezon\s+(\d+)\.?\s*Bölüm",
        title.strip(),
        re.IGNORECASE
    )

    if not match:
        return None

    return (
        match.group(1).strip().casefold(),
        int(match.group(2)),
        int(match.group(3))
    )

def self_test():
    samples = [
        ("Test Dizisi 1. Sezon 1. Bölüm",
         ("test dizisi", 1, 1)),
        ("Test Dizisi 2. Sezon 15. Bölüm",
         ("test dizisi", 2, 15)),
        ("Test Dizisi 3. Sezon 6. Bölüm",
         ("test dizisi", 3, 6)),
        ("Normal Film", None)
    ]

    for title, expected in samples:
        result = episode_key(title)
        if result != expected:
            raise ValueError("Eslesme testi basarisiz")

    print("4/4 eslesme testi basarili")

def main():
    print("SOYKEN AUTO REFRESH 1.1")

    self_test()

    content = PLAYLIST.read_text(
        encoding="utf-8-sig"
    )

    if not content.startswith("#EXTM3U"):
        raise ValueError("Gecersiz M3U")

    total = len(re.findall(
        r"^#EXTINF:", content, re.M
    ))

    print(f"Toplam icerik: {total}")
    print("M3U okuma testi basarili")
    print("Ana dosya degistirilmedi")

if __name__ == "__main__":
    main()
