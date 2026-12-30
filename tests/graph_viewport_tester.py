"""Regression tests for coordinate-based topology fitting."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import math
import unittest

from PySide6.QtWidgets import QApplication

from frontend.widgets.topology_graph import TopologyGraphWidget


class GraphViewportTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.widget = TopologyGraphWidget()
        self.widget.resize(1000, 600)
        self.widget.show()
        self.app.processEvents()

    def tearDown(self):
        self.widget.clear_graph()
        self.widget.close()
        self.widget.deleteLater()
        self.app.processEvents()

    def fit_positions(self, positions):
        self.widget._positions = positions
        self.widget.reset_view()
        self.app.processEvents()

        return self.widget.plot.getViewBox().viewRange()

    def assert_visible(self, positions, ranges):
        for x, y in positions.values():
            self.assertLessEqual(ranges[0][0], x)
            self.assertGreaterEqual(ranges[0][1], x)
            self.assertLessEqual(ranges[1][0], y)
            self.assertGreaterEqual(ranges[1][1], y)

    def test_empty_graph_has_valid_viewport(self):
        ranges = self.fit_positions({})

        for lower, upper in ranges:
            self.assertTrue(math.isfinite(lower))
            self.assertTrue(math.isfinite(upper))
            self.assertLess(lower, upper)

    def test_single_endpoint_is_visible(self):
        positions = {"a": (0.0, 0.0)}
        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)

    def test_offset_endpoint_is_visible(self):
        positions = {"a": (10.0, -5.0)}
        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)

    def test_multiple_endpoints_are_visible(self):
        positions = {
            "a": (-1.0, -1.0),
            "b": (1.0, 1.0),
            "c": (0.0, 0.5)
        }

        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)

    def test_horizontal_network_is_visible(self):
        positions = {
            "a": (-2.0, 0.0),
            "b": (2.0, 0.0)
        }

        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)

    def test_vertical_network_is_visible(self):
        positions = {
            "a": (0.0, -2.0),
            "b": (0.0, 2.0)
        }

        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)

    def test_overlapping_coordinates_remain_valid(self):
        positions = {
            "a": (1.0, 1.0),
            "b": (1.0, 1.0)
        }

        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)

        for lower, upper in ranges:
            self.assertLess(lower, upper)

    def test_repeated_fitting_is_stable(self):
        positions = {
            "a": (-1.0, -0.5),
            "b": (1.0, 0.5)
        }

        first = self.fit_positions(positions)
        second = self.fit_positions(positions)

        for first_axis, second_axis in zip(first, second):
            for a, b in zip(first_axis, second_axis):
                self.assertAlmostEqual(a, b, places=6)

    def test_dense_network_is_visible(self):
        positions = {
            str(i): (
                math.cos(i * 2 * math.pi / 200),
                math.sin(i * 2 * math.pi / 200)
            )
            for i in range(200)
        }

        ranges = self.fit_positions(positions)

        self.assert_visible(positions, ranges)


if __name__ == "__main__":
    unittest.main()
