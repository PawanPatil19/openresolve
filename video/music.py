"""Synthesizes the soundtrack for the OpenResolve intro video.

Every sound is generated here from oscillators and noise, with no samples or third-party audio,
so the track is an original work released with the rest of the repository under Apache-2.0.

    python video/music.py video/build/music.wav

Only numpy is needed. It is a modern electronic bed at 120 BPM (one beat = 0.5 s, one bar = 2 s)
on the same grid as video/scene.html: warm pads and a pulsing bass open it, the drums enter with
the logo, the problem scenes sit on a minor two-chord loop, a riser builds into the product
reveal at 22 s where the harmony lifts, and the outro resolves on a held major chord. Effects
are kept to a few soft transitions.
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
rng = np.random.default_rng(11)

# Section starts (seconds); keep in sync with SCENES in video/scene.html.
LOGO, PROBLEM, FIXES, BUILD, REVEAL, CODE, TRUST, OUTRO, END = 4, 8, 16, 20, 22, 32, 40, 46, 50
SCENE_CUTS = [PROBLEM, FIXES, CODE, TRUST]

# Voicings (MIDI). Before the reveal: Am9 / Fmaj9, two bars each. After: Fmaj9 G6 Am9 Cmaj9.
AM9, FMAJ9, G6, CMAJ9 = [57, 60, 64, 67, 71], [53, 57, 60, 64, 67], [55, 59, 62, 64, 69], [55, 59, 62, 64, 67]
ROOT = {tuple(AM9): 33, tuple(FMAJ9): 29, tuple(G6): 31, tuple(CMAJ9): 36}
TRIM = 0.78  # overall level; see main()
FINAL = [36, 48, 55, 59, 62, 64, 67, 71]


def chord_at(t: float) -> list[int]:
    if t < REVEAL:
        return [AM9, FMAJ9][int(t // 4) % 2]
    if t >= OUTRO:
        return [FMAJ9, G6, CMAJ9][min(int((t - OUTRO) // 2), 2)]
    return [FMAJ9, G6, AM9, CMAJ9][int((t - REVEAL) // 2) % 4]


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


def saw(freq: float | np.ndarray, t: np.ndarray, phase: float = 0.0) -> np.ndarray:
    ph = np.cumsum(np.broadcast_to(freq, t.shape)) / SR if np.ndim(freq) else t * freq
    return 2 * ((ph + phase) % 1.0) - 1


class Mix:
    def __init__(self) -> None:
        self.bus = {name: np.zeros((N, 2)) for name in ("drums", "bass", "pad", "arp", "fx")}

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
    t = tvec(0.5)
    freq = 46 + 70 * np.exp(-t / 0.03)
    body = np.sin(2 * np.pi * np.cumsum(freq) / SR) * np.exp(-t / 0.28)
    click = lowpass(rng.standard_normal(len(t)), 3500) * np.exp(-t / 0.003) * 0.15
    return np.tanh((body + click) * 1.2) * 0.85


def clap() -> np.ndarray:
    t = tvec(0.35)
    noise = highpass(lowpass(rng.standard_normal(len(t)), 4500), 1100)
    e = sum(np.exp(-np.maximum(t - d, 0) / 0.008) * (t >= d) for d in (0.0, 0.012))
    tail = np.exp(-np.maximum(t - 0.024, 0) / 0.12) * (t >= 0.024)
    return noise * (0.5 * e + tail) * 0.3


def hat(length: float = 0.05, decay: float = 0.014) -> np.ndarray:
    t = tvec(length)
    return highpass(rng.standard_normal(len(t)), 8000) * np.exp(-t / decay) * 0.22


def pad(notes: list[int], length: float, bright: float) -> np.ndarray:
    """Warm detuned-saw chord with slow attack and release."""
    t = tvec(length + 0.8)
    sig = np.zeros(len(t))
    for n in notes:
        for d in (-0.07, 0.0, 0.07):
            sig += saw(hz(n + d), t, rng.random())
    shape = np.minimum(1, t / 0.35) * np.clip((length + 0.8 - t) / 0.8, 0, 1)
    return lowpass(sig, bright) * shape / (len(notes) * 3) * 0.5


def bass_note(midi: int, length: float, cutoff: float) -> np.ndarray:
    t = tvec(length)
    f = hz(midi)
    sig = saw(f, t) * 0.6 + np.sin(2 * np.pi * f * t) * 0.8
    return lowpass(sig, cutoff) * np.minimum(1, t / 0.004) * np.exp(-t / (length * 0.9)) * 0.38


def pluck(midi: float, decay: float = 0.11) -> np.ndarray:
    t = tvec(0.5)
    f = hz(midi)
    tone = np.sin(2 * np.pi * f * t) + 0.25 * np.sin(4 * np.pi * f * t) + 0.08 * saw(f, t)
    return tone * np.minimum(1, t / 0.003) * np.exp(-t / decay) * 0.1


def swell(length: float) -> np.ndarray:
    """Reverse-cymbal style swell: filtered noise rising into a downbeat."""
    t = tvec(length)
    x = t / length
    return highpass(rng.standard_normal(len(t)), 3000) * x**3 * 0.22


def riser(length: float) -> np.ndarray:
    t = tvec(length)
    x = t / length
    tone = saw(110 * 2 ** (x * 3), t) * 0.5 + saw(110.6 * 2 ** (x * 3), t, 0.3) * 0.5
    return lowpass(tone, 3500) * x**2.5 * 0.12 + swell(length)


def boom() -> np.ndarray:
    t = tvec(2.5)
    sub = np.sin(2 * np.pi * np.cumsum(38 + 40 * np.exp(-t / 0.1)) / SR) * np.exp(-t / 0.9)
    return sub * 0.55


def whoosh(length: float = 0.6) -> np.ndarray:
    t = tvec(length)
    noise = highpass(lowpass(rng.standard_normal(len(t)), 2500), 300)
    return noise * np.sin(np.pi * t / length) ** 3 * 0.08


# ---- arrangement --------------------------------------------------------------------------------


def arrange(m: Mix) -> np.ndarray:
    duck = np.ones(N)
    k, cl, ch, oh = kick(), clap(), hat(), hat(0.25, 0.08)
    arp_pattern = [0, 2, 4, 1, 3, 2, 4, 3]

    # Pads: one chord per two seconds, opening up after the reveal.
    t = 0.0
    while t < END:
        bright = 1100 if t < LOGO else 1500 if t < REVEAL else 2400
        m.add("pad", t, pad(chord_at(t), 2.0, bright), gain=0.9 if t < REVEAL else 1.0)
        t += 2.0

    step = 0
    while step * STEP < END:
        t = step * STEP
        pos = step % 16
        chord = chord_at(t)
        root = ROOT[tuple(chord)]
        building = BUILD <= t < REVEAL or 45 <= t < OUTRO
        drums = t >= LOGO and not building
        if drums and pos % 4 == 0:
            m.add("drums", t, k)
            i = secs(t)
            n = min(secs(0.3), N - i)
            duck[i : i + n] = np.minimum(duck[i : i + n], 1 - 0.5 * np.exp(-np.arange(n) / SR / 0.09))
        if drums and t >= REVEAL and pos in (4, 12) and not (CODE <= t < TRUST):
            m.add("drums", t, cl)
        if t >= PROBLEM and not building:
            if pos % 4 == 2:
                m.add("drums", t, oh if t >= REVEAL else ch, pan=0.2, gain=0.8)
            elif pos % 2 == 1 and t >= REVEAL:
                m.add("drums", t, ch, pan=-0.2, gain=0.45)
        # Driving bass: eighth notes from the logo, sixteenths after the reveal.
        if t >= LOGO and (pos % 2 == 0 or t >= REVEAL) and not (t >= END):
            cutoff = 420 if t < REVEAL else 700
            m.add("bass", t, bass_note(root + 12 * (pos in (6, 14)), STEP * (2 if t < REVEAL else 1), cutoff),
                  gain=0.7 if not building else 0.5)
        # Arp: from the problem scene, quieter before the reveal.
        if t >= PROBLEM and not (BUILD <= t < REVEAL - 0.5):
            note = chord[arp_pattern[step % 8]] + 12
            m.add("arp", t, pluck(note), pan=0.3 if step % 2 else -0.3, gain=0.55 if t < REVEAL else 0.85)
        step += 1

    # Intro: a sub swell under the opening question, then a soft swell into the logo.
    tt = tvec(4.0)
    m.add("bass", 0.0, np.sin(2 * np.pi * hz(33) * tt) * np.minimum(1, tt / 2.5) * 0.25)
    m.add("fx", LOGO - 1.5, swell(1.5))
    m.add("fx", LOGO, boom(), gain=0.6)

    # Builds into the reveal and the outro.
    m.add("fx", BUILD, riser(REVEAL - BUILD))
    m.add("fx", REVEAL, boom())
    m.add("fx", 45.0, riser(1.0), gain=0.8)
    m.add("fx", OUTRO, boom(), gain=0.8)
    for cut in SCENE_CUTS:
        m.add("fx", cut - 0.35, whoosh())
    # A low, filtered down-sweep under the revocation.
    tt = tvec(1.0)
    m.add("fx", 43.4, lowpass(saw(220 * np.exp(-tt / 0.4) + 40, tt), 900) * np.exp(-tt / 0.5) * 0.12)

    # Ending: a held major chord that rings out.
    tt = tvec(DURATION - END)
    final = np.zeros(len(tt))
    for n in FINAL:
        for d in (-0.06, 0.0, 0.06):
            final += saw(hz(n + d), tt, rng.random())
    m.add("pad", END, lowpass(final, 1800) * np.minimum(1, tt / 0.05) * np.exp(-tt / 1.4) / 24 * 1.4)
    m.add("drums", END, k)
    return duck


def reverb(x: np.ndarray, seconds: float = 2.6, decay: float = 0.6) -> np.ndarray:
    n = secs(seconds)
    t = np.arange(n) / SR
    out = np.zeros_like(x)
    size = 1 << int(np.ceil(np.log2(len(x) + n)))
    for c in range(2):
        ir = lowpass(rng.standard_normal(n), 4000) * np.exp(-t / decay)
        ir /= np.sqrt(np.sum(ir**2))
        out[:, c] = np.fft.irfft(np.fft.rfft(x[:, c], size) * np.fft.rfft(ir, size), size)[: len(x)]
    return out


def echo(x: np.ndarray, delay: float = 0.375, fb: float = 0.35) -> np.ndarray:
    d = secs(delay)
    out = x.copy()
    for k in range(1, 4):
        g = fb**k
        out[k * d :, (k + 1) % 2] += x[: -k * d, k % 2] * g
    return out


def main(path: str) -> None:
    m = Mix()
    duck = arrange(m)[:, None]
    arp = echo(m.bus["arp"])
    mix = m.bus["drums"] + m.bus["bass"] * duck + m.bus["pad"] * (0.55 + 0.45 * duck) + arp + m.bus["fx"]
    mix += reverb(m.bus["pad"] * 0.6 + arp * 0.8 + m.bus["drums"] * 0.08 + m.bus["fx"] * 0.4) * 0.3
    mix = np.stack([highpass(mix[:, c], 25) for c in range(2)], axis=1)  # clean up sub rumble
    mix /= np.max(np.abs(mix)) + 1e-9
    mix = np.tanh(mix * 1.3) / np.tanh(1.3) * 0.89  # gentle glue, peaks near -1 dBFS
    # Section levels (dB): the intro and the workarounds sit lower so the reveal lifts in level,
    # not only in timbre. The overall trim lands the bed near -15 LUFS.
    keys = [(0, -3.5), (PROBLEM - 0.5, -3.5), (PROBLEM, -1.5), (FIXES, -1.5), (FIXES + 0.5, -3.0),
            (BUILD, -3.0), (REVEAL, 0.0), (END + 2, 0.0)]
    env_db = np.interp(np.arange(len(mix)) / SR, [k[0] for k in keys], [k[1] for k in keys])
    mix *= (10 ** (env_db / 20) * TRIM)[:, None]
    fade_out = secs(1.5)
    mix[-fade_out:] *= np.linspace(1, 0, fade_out)[:, None]
    pcm = (mix * 32767).astype("<i2")
    with wave.open(path, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(pcm.tobytes())


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "music.wav")
