"""Figure style for papers (IEEE two-column layout by default).

Widths follow the IEEE templates: one column is 3.5 in, two columns 7.16 in.
Fonts are serif at 8 pt and embedded as TrueType (pdf.fonttype 42), which
IEEE PDF eXpress accepts. Colours are the first slots of a categorical palette
validated for colour-vision deficiency on a white background; every series
also has a hatch or marker so figures survive greyscale printing.
"""

from __future__ import annotations

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402

ONE_COLUMN_IN = 3.5
TWO_COLUMN_IN = 7.16

# Two validated palettes (checked with the dataviz palette validator, light surface):
# * BARS: slots 1-4 of the reference order, for bars and stacks, where only
#   adjacent categories are compared (adjacent CVD dE >= 11.8, normal >= 20.5).
# * LINES: four slots that also pass when every pair of series can meet, as in
#   line and scatter plots (all-pairs CVD and normal-vision floors). Line figures
#   therefore show at most four series; the tables carry the rest.
# Several slots are below 3:1 contrast on white, so every figure is paired with
# a table of the same numbers, and series also differ by hatch, marker or dash.
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600"]
LINES = ["#257de0", "#f2a600", "#ee7fac", "#008a17"]
HATCHES = ["", "////", "....", "xxxx"]
MARKERS = ["o", "s", "^", "D"]
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#d9d9d9"


def apply() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["Liberation Serif", "Times New Roman", "Times", "DejaVu Serif"],
            "mathtext.fontset": "stix",
            "font.size": 8,
            "axes.titlesize": 8,
            "axes.labelsize": 8,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "legend.fontsize": 7,
            "legend.frameon": False,
            "axes.edgecolor": TEXT_2,
            "axes.labelcolor": TEXT,
            "xtick.color": TEXT_2,
            "ytick.color": TEXT_2,
            "text.color": TEXT,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.linewidth": 0.6,
            "xtick.major.width": 0.6,
            "ytick.major.width": 0.6,
            "axes.grid": True,
            "axes.grid.axis": "y",
            "grid.color": GRID,
            "grid.linewidth": 0.5,
            "axes.axisbelow": True,
            "lines.linewidth": 1.2,
            "lines.markersize": 4,
            "hatch.linewidth": 0.5,
            "hatch.color": "white",
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.02,
        }
    )
