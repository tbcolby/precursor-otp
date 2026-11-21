"""Renode capture sequence for One-Time Pad (not yet run).

Run from xous-dev-toolkit:
    python3 scripts/renode_capture.py --app otp --script ../precursor-otp/capture.py

Contract: run(ctl, outdir) -> number of failed steps. The app is already launched.
"""
import os


def run(ctl, outdir) -> int:
    failures = 0

    def shot(name):
        nonlocal failures
        if not ctl.try_screenshot(os.path.join(outdir, name)):
            failures += 1

    shot("01_list.png")
    ctl.inject_key("g")              # new pad
    ctl.inject_string("demo")
    ctl.timed_key("Down", after=1.0)
    ctl.timed_key("Left", after=1.0)  # 112 bytes
    shot("02_generate.png")
    ctl.inject_line("")              # create
    ctl.sleep(2.0)
    shot("03_list_with_pad.png")
    ctl.inject_line("")              # full pad view
    ctl.sleep(1.0)
    shot("04_view.png")
    ctl.timed_key("Right", after=1.0)
    shot("05_view_page2.png")
    ctl.timed_key("BackSpace", after=1.0)
    ctl.inject_key("e")              # encrypt
    ctl.inject_string("meet at noon")
    shot("06_encrypt.png")
    ctl.inject_line("")
    ctl.sleep(2.0)
    shot("07_ciphertext.png")
    ctl.timed_key("F4", after=1.0)
    ctl.inject_key("d")              # decrypt screen
    shot("08_decrypt.png")
    ctl.timed_key("F4", after=1.0)
    shot("09_list_after.png")
    return failures
