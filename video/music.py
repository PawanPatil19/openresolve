"""Synthesizes the soundtrack for the OpenResolve intro video.

Every sound is generated here from oscillators and noise, with no samples or third-party audio,
so the track is an original work released with the rest of the repository under Apache-2.0.

    python video/music.py video/build/music.wav

Only numpy is needed. It is an upbeat 120 BPM launch track (one beat = 0.5 s, one bar = 2 s)
on the same grid as video/scene.html: stabs on the kinetic words, an impact on the logo slam,
a minor-key groove under the problem, a build into a big major-key drop when OpenResolve
appears at 22 s, and a final hit on the outro. The cue times below mirror the ones in
scene.html.
"""

from __future__ import annotations

import sys
import wave

import numpy as np

SR = 44100
DURATION = 52.0
BEAT = 0.5
STEP = BEAT / 4  # sixteenth note
N = int(DURATION * SR)
rng = np.random.default_rng(7)

# Sections (seconds). The groove runs with drums in [start, end).
LOGO, PROBLEM, BUILD1, DROP, CODE, TRUST, BUILD2, OUTRO, END_HIT = 4, 8, 20, 22, 32, 40, 45, 46, 50

MAJOR = [[60, 64, 67, 72], [59, 62, 67, 71], [57, 60, 64, 69], [57, 60, 65, 69]]  # C G Am F
MAJOR_ROOTS = [36, 31, 33, 29]
MINOR = [[57, 60, 64, 69], [57, 60, 65, 69], [55, 60, 64, 67], [55, 59, 62, 67]]  # Am F C G
MINOR_ROOTS = [33, 29, 36, 31]

# On-screen moments that get a sound (see scene.html).
WORDS = [0.0, 0.5, 1.0, 1.5, 2.0]
POPS = [5.5, 9.5, 11.0, 11.5, 16.0, 16.5, 17.0, 23.0, 23.5, 24.0, 24.5, 26.0, 26.5, 27.0, 27.5, 28.0,
        40.0, 40.5, 41.0, 41.5, 42.0, 44.5, 47.5, 48.0]
WHOOSHES = [8.0, 16.0, 25.0, 32.0, 36.0, 40.0]
ZAPS = [18.0, 18.5, 19.0, 43.5, 43.625, 43.75, 43.875]
IMPACTS = [4.0, 12.0, 22.0, 46.0, 50.0]


def hz(midi: float) -> float:
    return float(440.0 * 2 ** ((midi - 69) / 12))


def secs(n: float) -> int:
    return int(round(n * SR))


def tvec(length: float) -> np.ndarray:
    return np.arange(secs(length)) / SR


def lowpass(x: np.ndarray, cutoff: float, order: int = 2) -> np.ndarray:
    spec = np.fft.rfft(x)
    f = np.fft.rfftfreq(len(x), 1 / SR)
    return np.fft.irfft(spec / np.sqrt(1 + (f / cutoff) ** (2 * order)), n=len(x))


def highpass(x: np.ndarray, cutoff: float) -> np.ndarray:
    return x - lowpass(x, cutoff)


def bandpass(x: np.ndarray, lo: float, hi: float) -> np.ndarray:
    return highpass(lowpass(x, hi), lo)


def saw(freq: float | np.ndarray, t: np.ndarray, phase: float = 0.0) -> np.ndarray:
    ph = np.cumsum(np.broadcast_to(freq, t.shape)) / SR if np.ndim(freq) else t * freq
    return 2 * ((ph + phase) % 1.0) - 1


def env(t: np.ndarray, attack: float, decay: float) -> np.ndarray:
    return np.minimum(1, t / max(attack, 1e-4)) * np.exp(-t / decay)


class Mix:
    def __init__(self) -> None:
        self.bus = {name: np.zeros((N, 2)) for name in ("drums", "bass", "synth", "fx")}

    def add(self, bus: str, start: float, sig: np.ndarray, pan: float = 0.0, gain: float = 1.0) -> None:
        i = secs(start)
        if i >= N or i < 0:
            return
        sig = sig[: N - i] * gain
        left, right = np.cos((pan + 1) * np.pi / 4), np.sin((pan + 1) * np.pi / 4)
        self.bus[bus][i : i + len(sig), 0] += sig * left
        self.bus[bus][i : i + len(sig), 1] += sig * right


# ---- instruments --------------------------------------------------------------------------------


def kick() -> np.ndarray:
    t = tvec(0.42)
    freq = 48 + 110 * np.exp(-t / 0.035)
    body = np.sin(2 * np.pi * np.cumsum(freq) / SR) * np.exp(-t / 0.2)
    click = highpass(rng.standard_normal(len(t)), 2000) * np.exp(-t / 0.004) * 0.4
    return np.tanh((body + click) * 1.8) * 0.9


def clap() -> np.ndarray:
    t = tvec(0.3)
    noise = bandpass(rng.standard_normal(len(t)), 900, 5000)
    e = sum(np.exp(-np.maximum(t - d, 0) / 0.01) * (t >= d) for d in (0.0, 0.011, 0.022))
    tail = np.exp(-np.maximum(t - 0.03, 0) / 0.09) * (t >= 0.03)
    return noise * (0.6 * e + tail) * 0.55


def snare() -> np.ndarray:
    t = tvec(0.2)
    body = np.sin(2 * np.pi * 190 * t) * np.exp(-t / 0.05)
    noise = bandpass(rng.standard_normal(len(t)), 1200, 9000) * np.exp(-t / 0.08)
    return (body * 0.5 + noise) * 0.5


def hat(open_: bool = False) -> np.ndarray:
    t = tvec(0.3 if open_ else 0.06)
    return highpass(rng.standard_normal(len(t)), 7500) * np.exp(-t / (0.11 if open_ else 0.018)) * 0.32


def crash() -> np.ndarray:
    t = tvec(2.5)
    return highpass(rng.standard_normal(len(t)), 4500) * np.exp(-t / 0.7) * 0.35


def stab(notes: list[int], length: float = 0.32, bright: float = 4200) -> np.ndarray:
    """Supersaw chord stab: seven detuned saws per note, plucky envelope."""
    t = tvec(length)
    sig = np.zeros(len(t))
    for n in notes:
        for d in (-0.16, -0.1, -0.04, 0.0, 0.04, 0.1, 0.16):
            sig += saw(hz(n + d), t, rng.random())
    sig = lowpass(sig, bright) * env(t, 0.003, length / 2.6)
    return sig / (len(notes) * 7) * 1.4


def pad(notes: list[int], length: float) -> np.ndarray:
    """Wide sustained supersaw chord for the drop, an octave down and up for size."""
    t = tvec(length + 0.3)
    sig = np.zeros(len(t))
    for n in [notes[0] - 12, *notes, notes[-1] + 12]:
        for d in (-0.12, 0.0, 0.12):
            sig += saw(hz(n + d), t, rng.random())
    shape = np.minimum(1, t / 0.02) * np.minimum(1, np.maximum(0, (length + 0.3 - t) / 0.3))
    return lowpass(sig, 2600) * shape / ((len(notes) + 2) * 3) * 0.55


def bass_note(midi: int, length: float = 0.11) -> np.ndarray:
    t = tvec(length)
    f = hz(midi)
    sig = 0.7 * saw(f, t) + 0.6 * np.sin(2 * np.pi * f * t) + 0.5 * np.sign(np.sin(2 * np.pi * f * t))
    sig = lowpass(sig, 900 + 1800 * 0.5) * env(t, 0.002, 0.09)
    return np.tanh(sig * 1.5) * 0.42


def pluck(midi: float, length: float = 0.22, decay: float = 0.08) -> np.ndarray:
    t = tvec(length)
    f = hz(midi)
    square = np.sign(np.sin(2 * np.pi * f * t)) * 0.5 + np.sin(2 * np.pi * 2 * f * t) * 0.3
    return lowpass(square, 5000) * env(t, 0.002, decay) * 0.22


def blip(up: bool = True) -> np.ndarray:
    t = tvec(0.14)
    f = (700 + 900 * (t / 0.14)) if up else (1500 - 900 * (t / 0.14))
    return np.sin(2 * np.pi * np.cumsum(f) / SR) * env(t, 0.002, 0.045) * 0.35


def whoosh(length: float = 0.45) -> np.ndarray:
    t = tvec(length)
    noise = bandpass(rng.standard_normal(len(t)), 500, 6000)
    shape = np.sin(np.pi * t / length) ** 2
    return noise * shape * 0.28


def zap() -> np.ndarray:
    t = tvec(0.22)
    f = 1500 * np.exp(-t / 0.05) + 120
    return np.tanh(saw(f, t) * 2) * env(t, 0.001, 0.07) * 0.28


def impact() -> np.ndarray:
    t = tvec(1.6)
    boom = np.sin(2 * np.pi * np.cumsum(40 + 80 * np.exp(-t / 0.08)) / SR) * np.exp(-t / 0.5)
    return np.tanh(boom * 2) * 0.7


def riser(length: float) -> np.ndarray:
    t = tvec(length)
    x = t / length
    tone = saw(200 * 2 ** (x * 3.5), t) * 0.35 + saw(201 * 2 ** (x * 3.5), t, 0.5) * 0.35
    noise = highpass(rng.standard_normal(len(t)), 1500) * 0.5
    return lowpass(tone, 6000) * x**2 * 0.3 + noise * x**3 * 0.3


def ding() -> np.ndarray:
    t = tvec(1.2)
    return sum(np.sin(2 * np.pi * hz(n) * t) * np.exp(-t / 0.35) for n in (84, 88, 91)) * 0.11


# ---- arrangement --------------------------------------------------------------------------------


def chord_at(t: float, start: float, chords: list[list[int]], roots: list[int]) -> tuple[list[int], int]:
    i = int((t - start) // 2) % 4
    return chords[i], roots[i]


def section(t: float) -> str:
    if t < LOGO:
        return "hook"
    if t < PROBLEM:
        return "logo"
    if t < BUILD1:
        return "problem"
    if t < DROP:
        return "build"
    if t < CODE:
        return "drop"
    if t < TRUST:
        return "code"
    if t < BUILD2:
        return "trust"
    if t < OUTRO:
        return "build"
    if t < END_HIT:
        return "outro"
    return "end"


def harmony(t: float) -> tuple[list[int], int]:
    s = section(t)
    if s in ("problem", "build") and t < DROP:
        return chord_at(t, PROBLEM, MINOR, MINOR_ROOTS)
    if s == "trust" or (s == "build" and t >= BUILD2):
        return chord_at(t, TRUST, MINOR, MINOR_ROOTS)
    start = {"logo": LOGO, "drop": DROP, "code": CODE, "outro": OUTRO}.get(s, LOGO)
    return chord_at(t, start, MAJOR, MAJOR_ROOTS)


def arrange(m: Mix) -> np.ndarray:
    duck = np.ones(N)
    k, cl, sn, ch, oh = kick(), clap(), snare(), hat(), hat(True)
    bass_steps = {2: 0, 3: 12, 6: 0, 7: 12, 10: 0, 11: 12, 13: 0, 14: 12}
    stab_steps = {"logo": [0, 3, 6, 10, 12], "drop": [0, 3, 6, 10, 12], "outro": [0, 3, 6, 10, 12],
                  "problem": [2, 6, 10, 14], "trust": [2, 6, 10, 14], "code": [0, 6, 12]}
    arp = [0, 1, 2, 3, 2, 1, 3, 2]

    step = 0
    while step * STEP < END_HIT:
        t = step * STEP
        s = section(t)
        pos = step % 16  # position in the bar
        chord, root = harmony(t)
        if s in ("logo", "problem", "drop", "code", "trust", "outro"):
            if pos % 4 == 0:
                m.add("drums", t, k)
                i = secs(t)
                n = min(secs(0.25), N - i)
                duck[i : i + n] = np.minimum(duck[i : i + n], 1 - 0.6 * np.exp(-np.arange(n) / SR / 0.07))
            if pos in (4, 12):
                m.add("drums", t, cl, gain=1.0 if s not in ("code", "problem") else 0.8)
            full = s in ("drop", "outro", "logo")
            if pos % 4 == 2:
                m.add("drums", t, oh if full else ch, pan=0.25)
            elif s != "code" or pos % 2 == 0:
                m.add("drums", t, ch, pan=-0.2, gain=0.55 + 0.25 * (pos % 2 == 0))
            if pos in bass_steps:
                m.add("bass", t, bass_note(root + bass_steps[pos]))
            if pos in stab_steps[s]:
                m.add("synth", t, stab(chord, 0.28 if full else 0.22, 5200 if full else 3200),
                      gain=1.0 if full else 0.7)
            if s in ("drop", "outro") and pos == 0:
                m.add("synth", t, pad(chord, 2.0), gain=0.8)
            if s in ("drop", "outro") or (s == "problem" and t >= 12):
                note = chord[arp[step % 8]] + 12
                m.add("synth", t, pluck(note), pan=0.35 if step % 2 else -0.35, gain=0.9 if s != "problem" else 0.55)
        step += 1

    # Hook: a chord stab and clap on each kinetic word, then a riser into the logo slam.
    for i, w in enumerate(WORDS):
        m.add("synth", w, stab(MAJOR[i % 4] if i < 4 else [55, 59, 62, 67, 74], 0.45 if i == 4 else 0.3), gain=1.1)
        m.add("drums", w, cl, gain=0.8)
        m.add("drums", w, k, gain=0.7)
    m.add("fx", 2.0, riser(2.0), gain=1.2)
    snare_roll(m, sn, 2.5, 4.0)

    # Builds: kick drops out, snare roll and riser, a beat of silence, then the drop.
    for start, end in ((BUILD1, DROP), (BUILD2, OUTRO)):
        m.add("fx", start, riser(end - start - 0.05), gain=1.3)
        snare_roll(m, sn, start, end - 0.25)
        for b in np.arange(start, end - 0.25, BEAT):
            chord, root = harmony(b)
            m.add("bass", b, bass_note(root + 12, 0.2), gain=0.8)
    for w in (20.5, 21.0, 21.5):  # "There's a better way."
        m.add("synth", w, stab([57, 60, 64, 69] if w < 21.5 else [55, 59, 62, 67, 71], 0.3), gain=1.2)

    for t in IMPACTS:
        m.add("fx", t, impact())
        m.add("drums", t, crash(), pan=0.1)
        m.add("drums", t, k)
    m.add("synth", 12.0, stab([56, 62, 65, 71], 0.6, 3000), gain=1.3)  # the "≠"
    m.add("synth", 43.0, stab([56, 62, 65, 71], 0.4, 3000), gain=1.0)  # deprovisioned
    for t in POPS:
        m.add("fx", t, blip(), pan=float(rng.uniform(-0.4, 0.4)))
    for t in WHOOSHES:
        m.add("fx", t - 0.3, whoosh(), pan=0.0)
    for t in ZAPS:
        m.add("fx", t, zap(), pan=float(rng.uniform(-0.3, 0.3)))
    # Power-down on the deprovision.
    tt = tvec(0.8)
    m.add("fx", 43.5, lowpass(saw(500 * np.exp(-tt / 0.3) + 40, tt), 2000) * np.exp(-tt / 0.4) * 0.25)
    # Code scene: key ticks while typing, success stab on the result, ding on "delivered".
    for i, t in enumerate(np.arange(32.4, 35.0, 0.0625)):
        tick = highpass(rng.standard_normal(secs(0.02)), 3000) * np.exp(-tvec(0.02) / 0.004) * 0.18
        m.add("fx", float(t), tick, pan=0.3 if i % 2 else -0.3)
    m.add("synth", 35.5, stab([60, 64, 67, 72, 76], 0.5), gain=1.2)
    m.add("fx", 37.0, ding())
    # The end: a big held chord that rings out.
    t = tvec(DURATION - END_HIT)
    final = np.zeros(len(t))
    for n in (48, 55, 60, 64, 67, 72, 76):
        for d in (-0.12, 0.0, 0.12):
            final += saw(hz(n + d), t, rng.random())
    m.add("synth", END_HIT, lowpass(final, 3500) * np.exp(-t / 1.1) / 21 * 1.6)
    m.add("bass", END_HIT, np.sin(2 * np.pi * hz(36) * t) * np.exp(-t / 0.9) * 0.5)
    return duck


def snare_roll(m: Mix, sn: np.ndarray, start: float, end: float) -> None:
    t, span = start, end - start
    while t < end:
        x = (t - start) / span
        m.add("drums", t, sn, gain=0.35 + 0.65 * x)
        t += STEP * 2 if x < 0.5 else STEP if x < 0.8 else STEP / 2


def reverb(x: np.ndarray, seconds: float = 1.8, decay: float = 0.4) -> np.ndarray:
    n = secs(seconds)
    t = np.arange(n) / SR
    out = np.zeros_like(x)
    size = 1 << int(np.ceil(np.log2(len(x) + n)))
    for c in range(2):
        ir = lowpass(rng.standard_normal(n), 5000) * np.exp(-t / decay)
        ir /= np.sqrt(np.sum(ir**2))
        out[:, c] = np.fft.irfft(np.fft.rfft(x[:, c], size) * np.fft.rfft(ir, size), size)[: len(x)]
    return out


def echo(x: np.ndarray, delay: float = 0.375, fb: float = 0.3) -> np.ndarray:
    d = secs(delay)
    out = x.copy()
    out[d:, 0] += x[:-d, 1] * fb
    out[2 * d :, 1] += x[: -2 * d, 0] * fb * 0.7
    return out


def main(path: str) -> None:
    m = Mix()
    duck = arrange(m)[:, None]
    synth = echo(m.bus["synth"]) * duck
    bass = m.bus["bass"] * duck
    mix = m.bus["drums"] * 0.9 + bass + synth * 0.85 + m.bus["fx"]
    mix += reverb(synth * 0.5 + m.bus["drums"] * 0.12 + m.bus["fx"] * 0.3) * 0.35
    mix /= np.max(np.abs(mix)) + 1e-9
    mix = np.tanh(mix * 1.6) / np.tanh(1.6) * 0.89  # glue and loudness, peaks near -1 dBFS
    fade_in, fade_out = secs(0.02), secs(1.2)
    mix[:fade_in] *= np.linspace(0, 1, fade_in)[:, None]
    mix[-fade_out:] *= np.linspace(1, 0, fade_out)[:, None]
    pcm = (mix * 32767).astype("<i2")
    with wave.open(path, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(pcm.tobytes())


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "music.wav")
