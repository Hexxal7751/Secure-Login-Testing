"""App icons, drawn on demand (no image files in the repository). Used by the manifest and the home-screen icon."""
import io

from PIL import Image, ImageDraw

SIZES = {"icon-192": (192, False), "icon-512": (512, False), "icon-maskable-512": (512, True),
         "apple-touch-icon": (180, True)}
_cache = {}


def render_icon(name):
    """PNG bytes for one of SIZES, or None if the name is unknown."""
    if name not in SIZES:
        return None
    if name not in _cache:
        size, maskable = SIZES[name]
        buffer = io.BytesIO()
        _draw(size, maskable).save(buffer, format="PNG", optimize=True)
        _cache[name] = buffer.getvalue()
    return _cache[name]


def _draw(size, maskable):
    big = size * 2                                           # draw twice as large, then shrink: smooth edges
    img = Image.new("RGB", (big, big))
    px = img.load()
    c1, c2, c3 = (124, 58, 237), (217, 70, 239), (6, 182, 212)   # purple -> fuchsia -> cyan
    for y in range(big):
        for x in range(big):
            t = (x + y) / (2 * big - 2)
            a, b, u = (c1, c2, t * 2) if t < .5 else (c2, c3, (t - .5) * 2)
            px[x, y] = tuple(int(a[i] + (b[i] - a[i]) * u) for i in range(3))
    if not maskable:                                         # normal icons get rounded corners
        mask = Image.new("L", (big, big), 0)
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, big - 1, big - 1], radius=int(big * .22), fill=255)
        rounded = Image.new("RGBA", (big, big), (0, 0, 0, 0))
        rounded.paste(img, (0, 0), mask)
        img = rounded
    draw = ImageDraw.Draw(img)
    scale = (.62 if maskable else .78) * big                 # maskable icons keep the art inside the safe zone

    def point(x, y):
        return (big / 2 + (x - .5) * scale, big / 2 + (y - .5) * scale)
    draw.polygon([point(.5, .08), point(.86, .22), point(.86, .52), point(.80, .70),
                  point(.5, .94), point(.20, .70), point(.14, .52), point(.14, .22)], fill=(255, 255, 255))
    draw.line([point(.33, .50), point(.46, .64), point(.69, .36)], fill=(91, 33, 182),
              width=max(2, int(big * .05)), joint="curve")
    return img.resize((size, size), Image.LANCZOS)


# END OF icons.py