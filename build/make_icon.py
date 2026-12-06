#!/usr/bin/env python3
"""LiquidDrive launcher icon: liquid-glass folder on a dark blue field,
cyan -> violet glow. Master 1024px, downscaled to the 5 Android densities."""
from PIL import Image, ImageDraw, ImageFilter
import os

OUT = os.path.expanduser('~/workspace/liquiddrive/build/icons')
os.makedirs(OUT, exist_ok=True)
S = 1024

def vgrad(w, h, top, bottom):
    base = Image.new('RGB', (1, h))
    px = base.load()
    for y in range(h):
        t = y / max(1, h - 1)
        px[0, y] = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    return base.resize((w, h))

def hgrad(w, h, left, right):
    base = Image.new('RGB', (w, 1))
    px = base.load()
    for x in range(w):
        t = x / max(1, w - 1)
        px[x, 0] = tuple(int(left[i] + (right[i] - left[i]) * t) for i in range(3))
    return base.resize((w, h))

# --- background: deep blue vertical gradient, rounded corners ---
bg = vgrad(S, S, (16, 42, 96), (5, 18, 52)).convert('RGBA')
mask = Image.new('L', (S, S), 0)
md = ImageDraw.Draw(mask)
md.rounded_rectangle([0, 0, S, S], radius=int(S * 0.225), fill=255)
bg.putalpha(mask)

# --- soft cyan / violet glow blobs, blurred ---
glow = Image.new('RGBA', (S, S), (0, 0, 0, 0))
gd = ImageDraw.Draw(glow)
gd.ellipse([60, 60, 560, 560], fill=(34, 211, 238, 150))
gd.ellipse([520, 480, 1000, 980], fill=(139, 92, 246, 150))
glow = glow.filter(ImageFilter.GaussianBlur(90))
bg = Image.alpha_composite(bg, glow)

# --- glass folder ---
# folder body + tab, frosted white with bright top edge
folder = Image.new('RGBA', (S, S), (0, 0, 0, 0))
fd = ImageDraw.Draw(folder)
# tab
fd.rounded_rectangle([250, 300, 470, 380], radius=28, fill=(255, 255, 255, 120), outline=(255, 255, 255, 200), width=5)
# body
fd.rounded_rectangle([210, 340, 814, 740], radius=48, fill=(255, 255, 255, 88), outline=(255, 255, 255, 210), width=6)
# bright top edge highlight
fd.line([250, 352, 774, 352], fill=(255, 255, 255, 235), width=7)
fd.line([262, 312, 458, 312], fill=(255, 255, 255, 200), width=5)
folder = folder.filter(ImageFilter.GaussianBlur(0.6))
bg = Image.alpha_composite(bg, folder)

# --- gradient up-arrow (upload to drive) inside the folder ---
arrow = Image.new('RGBA', (S, S), (0, 0, 0, 0))
ad = ImageDraw.Draw(arrow)
# shaft + head
ad.polygon([(512, 430), (610, 540), (556, 540), (556, 660), (468, 660), (468, 540), (414, 540)], fill=(255, 255, 255, 255))
# gradient fill through the arrow mask
grad = hgrad(S, S, (34, 211, 238), (139, 92, 246)).convert('RGBA')
am = Image.new('L', (S, S), 0)
amd = ImageDraw.Draw(am)
amd.polygon([(512, 430), (610, 540), (556, 540), (556, 660), (468, 660), (468, 540), (414, 540)], fill=255)
grad.putalpha(am)
bg = Image.alpha_composite(bg, grad)
# subtle white rim on the arrow
ad2 = ImageDraw.Draw(bg)
ad2.line([(512, 430), (610, 540)], fill=(255, 255, 255, 90), width=4)

# --- soft bottom shadow under folder ---
sh = Image.new('RGBA', (S, S), (0, 0, 0, 0))
sd = ImageDraw.Draw(sh)
sd.ellipse([260, 700, 764, 790], fill=(0, 0, 0, 90))
sh = sh.filter(ImageFilter.GaussianBlur(24))
bg = Image.alpha_composite(bg, sh)

bg.save(os.path.join(OUT, 'icon-master-1024.png'))
for name, px in [('mdpi', 48), ('hdpi', 72), ('xhdpi', 96), ('xxhdpi', 144), ('xxxhdpi', 192)]:
    bg.resize((px, px), Image.LANCZOS).save(os.path.join(OUT, f'ic_launcher-{name}.png'))
    print(name, px, 'px written')
print('master bytes:', os.path.getsize(os.path.join(OUT, 'icon-master-1024.png')))
