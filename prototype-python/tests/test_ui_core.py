"""Logique d'interface sans fenêtre : contraste du thème, centre de notifications, état de protection."""

import unittest

from secsuite.ui import theme as T
from secsuite.ui.notify import DEDUP_S, HISTORY, NotificationCenter, route
from secsuite.ui.status import Facts, evaluate
from secsuite.ui.widgets import wheel_notches, _apply_wheel, _find_scroll_canvas


def _lum(h):
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contrast(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


class ThemeContrastTests(unittest.TestCase):
    """WCAG AA (4,5:1) : texte normal de 9-10 pt, donc pas d'assouplissement « grand texte »."""

    def test_text_colors_on_every_surface(self):
        for fg in ("TEXT", "MUTED", "ACCENT", "OK", "WARN", "DANGER"):
            for bg in ("BG", "SIDEBAR", "SURFACE", "SURFACE_2"):
                with self.subTest(fg=fg, bg=bg):
                    self.assertGreaterEqual(contrast(getattr(T, fg), getattr(T, bg)), 4.5)

    def test_button_labels_including_hover(self):
        for bg in (T.ACCENT_BG, T.ACCENT_HOVER, T.START_BG, T.START_HOVER, T.STOP_BG, T.STOP_HOVER):
            with self.subTest(bg=bg):
                self.assertGreaterEqual(contrast("#ffffff", bg), 4.5)
        self.assertGreaterEqual(contrast(T.DANGER, T.DANGER_SOFT_BG), 4.5)

    def test_hover_darkens_instead_of_lightening(self):
        for base, hover in ((T.ACCENT_BG, T.ACCENT_HOVER), (T.START_BG, T.START_HOVER), (T.STOP_BG, T.STOP_HOVER)):
            self.assertLess(_lum(hover), _lum(base))


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.t = [0.0]
        self.nc = NotificationCenter(clock=lambda: self.t[0])

    def test_duplicates_within_window_are_merged(self):
        self.assertTrue(self.nc.push("Attaque", "danger"))
        self.t[0] = DEDUP_S - 1
        self.assertFalse(self.nc.push("Attaque", "danger"))
        self.assertEqual(len(self.nc.items), 1)
        self.assertEqual(self.nc.items[0].count, 2)
        self.t[0] += DEDUP_S + 1
        self.assertTrue(self.nc.push("Attaque", "danger"))
        self.assertEqual(len(self.nc.items), 2)

    def test_history_is_bounded_and_unread_tracked(self):
        for i in range(HISTORY + 20):
            self.t[0] += DEDUP_S + 1
            self.nc.push(f"m{i}", "warn")
        self.assertEqual(len(self.nc.items), HISTORY)
        self.assertEqual(self.nc.items[0].message, f"m{HISTORY + 19}")   # le plus récent en tête
        self.nc.push("grave", "danger")
        self.assertEqual(self.nc.worst_unread, "danger")
        self.nc.mark_read()
        self.assertEqual(self.nc.unread, 0)
        self.assertIsNone(self.nc.worst_unread)

    def test_routing(self):
        # fenêtre cachée : les alertes partent dans Windows, les confirmations banales non
        self.assertTrue(route("danger", False).system)
        self.assertFalse(route("ok", False).system)
        self.assertFalse(route("ok", False).toast)
        # fenêtre visible : toast ; Windows seulement pour une alerte marquée « system »
        r = route("warn", True)
        self.assertEqual((r.toast, r.system), (True, False))
        self.assertTrue(route("danger", True, system=True).system)
        self.assertFalse(route("info", True, system=True).system)
        self.assertTrue(route("info", False, system=True).system)
        self.assertFalse(route("ok", True).record)     # « Copié » n'encombre pas l'historique
        self.assertTrue(route("info", True).record)


class StatusTests(unittest.TestCase):
    def test_all_good(self):
        st = evaluate(Facts(vpn="Proton", killswitch="active", killswitch_mode="vpn"))
        self.assertEqual(st.level, "ok")
        self.assertTrue(any("Proton" in t for _, t in st.lines))

    def test_worst_wins_and_is_listed_first(self):
        st = evaluate(Facts(vpn="Proton", threats=2))
        self.assertEqual(st.level, "danger")
        self.assertEqual(st.lines[0][0], "danger")

    def test_tripped_guard_public_network_and_busy_killswitch(self):
        self.assertEqual(evaluate(Facts(guard="tripped")).level, "danger")
        self.assertEqual(evaluate(Facts(public_network=True)).level, "warn")
        self.assertEqual(evaluate(Facts(public_network=True, vpn="X")).level, "ok")
        busy = evaluate(Facts(killswitch="activating"))
        self.assertEqual(busy.level, "info")     # une opération en cours n'est jamais un avertissement
        self.assertEqual(evaluate(Facts(killswitch="interrupted")).level, "warn")
        self.assertEqual(evaluate(Facts(threat_monitor=False)).level, "warn")

    def test_tooltip_fits_windows_limit(self):
        st = evaluate(Facts(threats=3, guard="tripped", public_network=True, threat_monitor=False, unread_danger=4))
        self.assertLessEqual(len(st.tooltip), 127)
        self.assertTrue(st.tooltip.startswith("Security Suite AIO"))


class PageContractTests(unittest.TestCase):
    """navigate() appelle page.on_show() SANS garde : toute page montée doit définir on_show,
    sinon l'ouvrir depuis la barre latérale lève AttributeError (régression v0.17.0 : fim, defaultdeny)."""

    def test_every_mounted_page_defines_on_show(self):
        from secsuite.ui.app import PAGE_CLASSES
        for key, cls in PAGE_CLASSES.items():
            with self.subTest(page=key):
                self.assertTrue(
                    callable(getattr(cls, "on_show", None)),
                    f"{cls.__name__} doit définir on_show (appelé par navigate)")


class WheelNotchesTests(unittest.TestCase):
    """Défilement molette ET pavé tactile (trackpad). L'ancien ``int(delta/120)`` tronquait
    les petits deltas d'un trackpad de précision à 0 → impossible de défiler sans souris."""

    def test_mouse_wheel_one_notch_per_event(self):
        accum, n = wheel_notches(0.0, 120)
        self.assertEqual(n, 1)
        self.assertEqual(accum, 0.0)
        accum, n = wheel_notches(0.0, -120)
        self.assertEqual(n, -1)

    def test_trackpad_small_delta_not_lost(self):
        # Un trackpad envoie ~40 par micro-geste : trois gestes = un cran, rien n'est perdu.
        accum = 0.0
        results = []
        for _ in range(3):
            accum, n = wheel_notches(accum, 40)
            results.append(n)
        self.assertEqual(results, [0, 0, 1])   # l'ancien code aurait donné [0, 0, 0]

    def test_trackpad_accumulates_both_directions(self):
        accum, n = wheel_notches(0.0, 40)
        self.assertEqual(n, 0)
        accum, n = wheel_notches(accum, -40)   # geste inverse : retour à zéro
        self.assertEqual(n, 0)
        self.assertAlmostEqual(accum, 0.0)

    def test_large_delta_many_notches(self):
        accum, n = wheel_notches(0.0, 360)
        self.assertEqual(n, 3)
        self.assertEqual(accum, 0.0)

    def test_remainder_carried_over(self):
        accum, n = wheel_notches(0.0, 100)
        self.assertEqual(n, 0)
        self.assertEqual(accum, 100.0)
        accum, n = wheel_notches(accum, 100)   # 200 cumulés → 1 cran, reste 80
        self.assertEqual(n, 1)
        self.assertEqual(accum, 80.0)


class ApplyWheelTests(unittest.TestCase):
    """_apply_wheel lit le delta BRUT (chaîne %D) : indispensable car tkinter met event.delta
    à 0 pour un delta FRACTIONNAIRE de pavé tactile → c'était la vraie cause du « pas de scroll »."""

    class _FakeCanvas:
        def __init__(self):
            self.scrolled = 0
        def yview_scroll(self, n, what):
            self.scrolled += n

    def test_fractional_delta_string_scrolls(self):
        # Un trackpad haute résolution envoie p. ex. "7.5" : float(...) fonctionne, getint aurait donné 0.
        c = self._FakeCanvas()
        for _ in range(16):
            _apply_wheel(c, "7.5")      # 16 × 7,5 = 120 → 1 cran
        self.assertEqual(c.scrolled, -1)

    def test_integer_wheel_delta_string(self):
        c = self._FakeCanvas()
        _apply_wheel(c, "120")
        _apply_wheel(c, "-240")
        self.assertEqual(c.scrolled, -1 + 2)   # +120 → -1 ; -240 → +2

    def test_garbage_delta_ignored(self):
        c = self._FakeCanvas()
        _apply_wheel(c, "")          # ne doit pas lever
        _apply_wheel(c, "abc")
        self.assertEqual(c.scrolled, 0)


class FindScrollCanvasTests(unittest.TestCase):
    """Le routage global remonte la hiérarchie des widgets pour trouver la zone scrollable sous le
    pointeur : c'est ce qui fait défiler le ruban de gauche (pointeur sur un élément plein largeur)."""

    class _W:
        def __init__(self, master=None):
            self.master = master

    def test_finds_canvas_on_ancestor(self):
        canvas = object()
        region = self._W()
        region._wheel_canvas = canvas          # la zone (ruban / ScrollFrame) porte le canvas
        inner = self._W(master=region)
        item = self._W(master=inner)
        label = self._W(master=item)           # pointeur posé sur un libellé profond
        self.assertIs(_find_scroll_canvas(label), canvas)

    def test_nearest_region_wins(self):
        outer, inner_c = object(), object()
        outer_region = self._W(); outer_region._wheel_canvas = outer
        inner_region = self._W(master=outer_region); inner_region._wheel_canvas = inner_c
        leaf = self._W(master=inner_region)
        self.assertIs(_find_scroll_canvas(leaf), inner_c)   # la plus proche l'emporte

    def test_none_when_no_region(self):
        a = self._W(); b = self._W(master=a)
        self.assertIsNone(_find_scroll_canvas(b))
        self.assertIsNone(_find_scroll_canvas(None))


if __name__ == "__main__":
    unittest.main()
