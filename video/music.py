"""Synthesizes the soundtrack for the OpenResolve intro video.

Every sound is generated here from oscillators and noise, with no samples or third-party audio,
so the track is an original work released with the rest of the repository under Apache-2.0.

    python video/music.py video/build/music.wav

Only numpy is needed. The arrangement follows the scenes in video/scene.html: a quiet,
minor-key opening while the problem is shown, a lift with drums when OpenResolve appears at
25 s, and a held major chord for the outro.
"""

from __future__ import annotations

import sys
import wave

import numpy as np

SR = 44100
DURATION = 66.0
BPM = 96
BEAT = 60 / BPM
BAR = 4 * BEAT  # 2.5 s
REVEAL = 25.0  # OpenResolve appears (bar 10)
OUTRO = 57.5  # final chord (bar 23)
SCENE_CUTS = [6.0, 16.0, 25.0, 39.0, 50.0, 58.0]

N = int(DURATION * SR)
rng = np.random.default_rng(19)

# Am7 - Fmaj7 - Cadd9 - G6, one chord per bar
CHORDS = [[57, 60, 64, 67], [53, 57, 60, 64], [55, 60, 64, 74], [55, 59, 62, 64]]
ROOTS = [33, 29, 36, 31]
FINAL = [48, 55, 60, 64, 67, 74]


def hz(midi: float) -> float:
    return float(440.0 * 2 ** ((midi - 69) / 12))


def secs(n: float) -> int:
    return int(n * SR)


def lowpass(x: np.ndarray, cutoff: float, order: int = 2) -> np.ndarray:
    spec = np.fft.rfft(x, axis=0)
    f = np.fft.rfftfreq(x.shape[0], 1 / SR)
    gain = 1 / np.sqrt(1 + (f / cutoff) ** (2 * order))
    return np.fft.irfft(spec * (gain[:, None] if x.ndim == 2 else gain), n=x.shape[0], axis=0)


def highpass(x: np.ndarray, cutoff: float) -> np.ndarray:
    return x - lowpass(x, cutoff, order=2)


def adsr(n: int, a: float, r: float) -> np.ndarray:
    env = np.ones(n)
    na, nr = min(secs(a), n), min(secs(r), n)
    env[:na] = np.linspace(0, 1, na)
    if nr:
        env[n - nr :] *= np.linspace(1, 0, nr)
    return env


def saw(freq: float, n: int, phase: float = 0.0) -> np.ndarray:
    t = np.arange(n) / SR
    return 2 * ((t * freq + phase) % 1.0) - 1


def place(buf: np.ndarray, start: float, sig: np.ndarray, pan: float = 0.0) -> None:
    """Mixes a mono signal into the stereo buffer at `start` seconds, with constant-power pan."""
    i = secs(start)
    if i >= N:
        return
    sig = sig[: N - i]
    left, right = np.cos((pan + 1) * np.pi / 4), np.sin((pan + 1) * np.pi / 4)
    buf[i : i + len(sig), 0] += sig * left
    buf[i : i + len(sig), 1] += sig * right


def pad_bus() -> np.ndarray:
    bus = np.zeros((N, 2))
    bars = int(OUTRO / BAR)
    for b in range(bars):
        start = b * BAR
        chord = CHORDS[b % 4]
        n = secs(BAR + 0.6)
        cutoff = 650 if start < REVEAL else 1700
        level = 0.07 if start < REVEAL else 0.08
        for k, note in enumerate(chord):
            voice = np.zeros(n)
            for det in (-0.09, 0.0, 0.09):
                voice += saw(hz(note + det), n, phase=rng.random())
            voice = lowpass(voice, cutoff) * adsr(n, 0.5, 0.9) * level
            place(bus, start, voice, pan=(k / (len(chord) - 1)) * 1.2 - 0.6)
    # final chord, swelling in and ringing out
    n = N - secs(OUTRO)
    for k, note in enumerate(FINAL):
        voice = sum(saw(hz(note + d), n, phase=rng.random()) for d in (-0.08, 0.0, 0.08))
        env = adsr(n, 0.25, 6.0) * np.exp(-np.arange(n) / SR / 9)
        place(bus, OUTRO, lowpass(voice, 2200) * env * 0.07, pan=(k / (len(FINAL) - 1)) * 1.4 - 0.7)
    return bus


def pluck(freq: float, length: float = 0.5, decay: float = 0.22) -> np.ndarray:
    n = secs(length)
    t = np.arange(n) / SR
    tone = np.sin(2 * np.pi * freq * t) + 0.35 * np.sin(4 * np.pi * freq * t) + 0.12 * np.sin(6 * np.pi * freq * t)
    return tone * np.exp(-t / decay) * np.minimum(1, t / 0.004)


def arp_bus() -> np.ndarray:
    bus = np.zeros((N, 2))
    pattern = [0, 2, 1, 3, 2, 1, 3, 2]
    step = BEAT / 2
    t = 2 * BAR
    i = 0
    while t < OUTRO:
        chord = CHORDS[int(t // BAR) % 4]
        after = t >= REVEAL
        if after and step != BEAT / 4:
            step = BEAT / 4
        note = chord[pattern[i % len(pattern)]] + 12
        vel = (0.055 if after else 0.04) * (1.0 if i % 4 == 0 else 0.75)
        place(bus, t, pluck(hz(note)) * vel, pan=0.25 if i % 2 else -0.25)
        t += step
        i += 1
    # ping-pong echo, dotted eighth
    d = secs(BEAT * 0.75)
    echo = np.zeros_like(bus)
    echo[d:, 0] = bus[:-d, 1] * 0.38
    echo[2 * d :, 1] = bus[: -2 * d, 0] * 0.28
    return lowpass(bus + echo, 5200)


def bass_bus() -> np.ndarray:
    bus = np.zeros((N, 2))
    t = REVEAL
    while t < OUTRO:
        root = ROOTS[int(t // BAR) % 4]
        n = secs(BEAT * 0.95)
        tt = np.arange(n) / SR
        sig = (np.sin(2 * np.pi * hz(root + 12) * tt) + 0.25 * np.sin(4 * np.pi * hz(root + 12) * tt))
        sig *= adsr(n, 0.01, 0.12) * 0.16
        place(bus, t + BEAT / 2, sig)  # off-beat bass
        t += BEAT
    return bus


def drum_bus() -> tuple[np.ndarray, np.ndarray]:
    bus = np.zeros((N, 2))
    duck = np.ones(N)
    # kick from the reveal
    n = secs(0.45)
    tt = np.arange(n) / SR
    freq = 45 + 85 * np.exp(-tt / 0.045)
    kick = np.sin(2 * np.pi * np.cumsum(freq) / SR) * np.exp(-tt / 0.16) * 0.42
    t = REVEAL
    while t < OUTRO - 0.01:
        place(bus, t, kick)
        i = secs(t)
        m = min(secs(0.32), N - i)
        duck[i : i + m] = np.minimum(duck[i : i + m], 1 - 0.45 * np.exp(-np.arange(m) / SR / 0.09))
        t += BEAT
    # hats: soft off-beat eighths in the opening, sixteenths after the reveal
    n = secs(0.09)
    hat = highpass(rng.standard_normal(n), 7000) * np.exp(-np.arange(n) / SR / 0.018)
    t = 2 * BAR + BEAT / 2
    while t < OUTRO - 0.01:
        after = t >= REVEAL
        place(bus, t, hat * (0.07 if after else 0.04), pan=0.3)
        t += BEAT / 4 if after else BEAT
    return bus, duck


def fx_bus() -> np.ndarray:
    """Soft risers into each scene change, plus a chime when the logo forms."""
    bus = np.zeros((N, 2))
    for cut in SCENE_CUTS:
        n = secs(0.9)
        noise = highpass(lowpass(rng.standard_normal(n), 3500), 400)
        env = np.linspace(0, 1, n) ** 2.5
        place(bus, cut - 0.9, noise * env * 0.05, pan=-0.2)
        place(bus, cut - 0.9, np.roll(noise, 997) * env * 0.05, pan=0.2)
    for k, note in enumerate([72, 79, 84]):
        place(bus, 1.5 + k * 0.08, pluck(hz(note), 2.0, 0.7) * 0.05, pan=(k - 1) * 0.4)
    return bus


def reverb(x: np.ndarray, seconds: float = 2.6, mix: float = 0.28) -> np.ndarray:
    n = secs(seconds)
    t = np.arange(n) / SR
    out = np.zeros_like(x)
    for ch in range(2):
        ir = lowpass(rng.standard_normal(n), 4500) * np.exp(-t / 0.55)
        ir /= np.sqrt(np.sum(ir**2))
        size = 1 << int(np.ceil(np.log2(len(x) + n)))
        wet = np.fft.irfft(np.fft.rfft(x[:, ch], size) * np.fft.rfft(ir, size), size)[: len(x)]
        out[:, ch] = wet
    return x * (1 - mix) + out * mix


def main(path: str) -> None:
    drums, duck = drum_bus()
    music = pad_bus() * duck[:, None] + arp_bus() + bass_bus() * duck[:, None] + fx_bus()
    mix = reverb(music) + drums
    mix /= np.max(np.abs(mix)) + 1e-9
    mix = np.tanh(mix * 1.2) / np.tanh(1.2) * 0.89  # gentle limiter, peaks near -1 dBFS
    fade_in, fade_out = secs(0.3), secs(2.5)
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
