# -*- coding: utf-8 -*-
import unittest
from datetime import datetime, timedelta

from secsuite.scanner import schedule as sm


class ScheduleConfigTests(unittest.TestCase):
    def test_parse_time(self):
        self.assertEqual(sm.parse_time("18:00"), (18, 0))
        self.assertEqual(sm.parse_time("07:05"), (7, 5))
        for bad in ("24:00", "18:60", "xx:yy", "1800"):
            with self.assertRaises(ValueError):
                sm.parse_time(bad)

    def test_parse_time_str_normalises_and_falls_back(self):
        self.assertEqual(sm.parse_time_str("7:5"), "07:05")
        self.assertEqual(sm.parse_time_str("nope"), "18:00")

    def test_from_dict_sanitises(self):
        s = sm.Schedule.from_dict({"enabled": True, "frequency": "bogus", "time": "9:3",
                                   "idle_hours": "2.5", "disks": ["C:/"]})
        self.assertTrue(s.enabled)
        self.assertEqual(s.frequency, "weekly")        # fréquence inconnue -> hebdo
        self.assertEqual(s.time, "09:03")
        self.assertEqual(s.idle_hours, 2.5)
        self.assertEqual(s.disks, ["C:/"])
        self.assertIsNone(sm.Schedule.from_dict({}).disks)    # [] / absent -> None (tous)

    def test_roundtrip(self):
        s = sm.Schedule(enabled=True, frequency="monthly", time="06:30", idle_mode=True, idle_hours=1.0,
                        reboot_after=True, disks=["C:/", "D:/"])
        self.assertEqual(sm.Schedule.from_dict(s.to_dict()), s)


class DueTests(unittest.TestCase):
    def test_disabled_never_due(self):
        s = sm.Schedule(enabled=False, time="18:00")
        self.assertFalse(sm.due(s, None, datetime(2026, 11, 30, 19, 0)))

    def test_before_time_not_due(self):
        s = sm.Schedule(enabled=True, frequency="daily", time="18:00")
        self.assertFalse(sm.due(s, None, datetime(2026, 11, 30, 17, 59)))
        self.assertTrue(sm.due(s, None, datetime(2026, 11, 30, 18, 0)))

    def test_interval_gates_by_frequency(self):
        # hebdomadaire calé sur le jour de semaine du 7/12/2026
        s = sm.Schedule(enabled=True, frequency="weekly", time="18:00", weekday=datetime(2026, 12, 7).weekday())
        last = datetime(2026, 11, 30, 18, 0)
        self.assertFalse(sm.due(s, last, datetime(2026, 12, 3, 18, 0)))   # mauvais jour + < 7
        self.assertTrue(sm.due(s, last, datetime(2026, 12, 7, 18, 0)))    # bon jour, 7 jours
        daily = sm.Schedule(enabled=True, frequency="daily", time="18:00")
        self.assertFalse(sm.due(daily, last, datetime(2026, 11, 30, 23, 0)))  # même jour
        self.assertTrue(sm.due(daily, last, datetime(2026, 12, 1, 18, 0)))    # lendemain

    def test_weekly_fires_only_on_chosen_weekday(self):
        s = sm.Schedule(enabled=True, frequency="weekly", time="18:00", weekday=2)   # mercredi
        wed = datetime(2026, 12, 2, 18, 0)      # 2 déc. 2026 = mercredi
        thu = datetime(2026, 12, 3, 18, 0)
        self.assertEqual(wed.weekday(), 2)
        self.assertTrue(sm.due(s, None, wed))
        self.assertFalse(sm.due(s, None, thu))

    def test_monthly_fires_on_chosen_day_with_clamp(self):
        s = sm.Schedule(enabled=True, frequency="monthly", time="08:00", day_of_month=15)
        self.assertTrue(sm.due(s, None, datetime(2026, 6, 15, 8, 0)))
        self.assertFalse(sm.due(s, None, datetime(2026, 6, 14, 8, 0)))
        # jour 31 demandé en février -> se cale sur le dernier jour (28 en 2026)
        feb = sm.Schedule(enabled=True, frequency="monthly", time="08:00", day_of_month=31)
        self.assertEqual(sm.scheduled_day(feb, datetime(2026, 2, 1)), 28)
        self.assertTrue(sm.due(feb, None, datetime(2026, 2, 28, 8, 0)))

    def test_quarterly_needs_both_day_and_interval(self):
        s = sm.Schedule(enabled=True, frequency="quarterly", time="08:00", day_of_month=10)
        last = datetime(2026, 1, 10, 8, 0)
        self.assertFalse(sm.due(s, last, datetime(2026, 2, 10, 8, 0)))   # bon jour mais ~1 mois < 3
        self.assertTrue(sm.due(s, last, datetime(2026, 4, 10, 8, 0)))    # bon jour + ~3 mois


class SchedulerStateTests(unittest.TestCase):
    def setUp(self):
        self.sch = sm.ScanScheduler()

    def test_off_and_scheduled(self):
        off = sm.Schedule(enabled=False)
        self.assertEqual(self.sch.evaluate(off, None, datetime(2026, 11, 30, 19, 0), True), sm.OFF)
        on = sm.Schedule(enabled=True, frequency="daily", time="18:00")
        self.assertEqual(self.sch.evaluate(on, None, datetime(2026, 11, 30, 17, 0), True), sm.SCHEDULED)

    def test_run_immediately_without_idle_mode(self):
        s = sm.Schedule(enabled=True, frequency="daily", time="18:00", idle_mode=False)
        self.assertEqual(self.sch.evaluate(s, None, datetime(2026, 11, 30, 18, 1), False), sm.RUN)

    def test_idle_mode_counts_then_runs_and_resets_on_activity(self):
        s = sm.Schedule(enabled=True, frequency="daily", time="18:00", idle_mode=True, idle_hours=3.0)
        t0 = datetime(2026, 11, 30, 18, 0)
        self.assertEqual(self.sch.evaluate(s, None, t0, idle=True), sm.COUNTING)        # démarre le décompte
        self.assertEqual(self.sch.evaluate(s, None, t0 + timedelta(hours=2), True), sm.COUNTING)
        # activité -> remise à zéro
        self.assertEqual(self.sch.evaluate(s, None, t0 + timedelta(hours=2, minutes=30), idle=False), sm.WAITING)
        self.assertIsNone(self.sch.idle_since)
        # nouveau décompte complet
        t1 = t0 + timedelta(hours=3)
        self.assertEqual(self.sch.evaluate(s, None, t1, True), sm.COUNTING)
        self.assertEqual(self.sch.evaluate(s, None, t1 + timedelta(hours=3), True), sm.RUN)

    def test_idle_remaining(self):
        s = sm.Schedule(enabled=True, frequency="daily", time="18:00", idle_mode=True, idle_hours=3.0)
        t0 = datetime(2026, 11, 30, 18, 0)
        self.sch.evaluate(s, None, t0, idle=True)
        self.assertAlmostEqual(self.sch.idle_remaining(s, t0 + timedelta(hours=1)), 2 * 3600, delta=1)


if __name__ == "__main__":
    unittest.main()
