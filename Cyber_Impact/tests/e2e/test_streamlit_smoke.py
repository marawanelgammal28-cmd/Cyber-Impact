"""Optional browser smoke tests. Start Streamlit before running this file."""
from __future__ import annotations

import os

import pytest
from playwright.sync_api import expect, sync_playwright

pytestmark = pytest.mark.e2e
BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:8501")


def test_auth_screen_renders_and_rejects_invalid_credentials():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        try:
            page.goto(BASE_URL, wait_until="domcontentloaded", timeout=30_000)
            expect(page.get_by_text("Welcome back", exact=True)).to_be_visible(timeout=20_000)
            page.get_by_label("Username").fill("qa-user-that-does-not-exist")
            page.get_by_label("Password").fill("NotARealPassword-For-QA-2026")
            page.get_by_role("button", name="Sign In").click()
            expect(page.get_by_text("The username or password is incorrect", exact=False)).to_be_visible(timeout=15_000)
        finally:
            browser.close()


def test_configured_soc_account_can_reach_authenticated_workspace():
    username = os.getenv("QA_SOC_USERNAME")
    password = os.getenv("QA_SOC_PASSWORD")
    if not username or not password:
        pytest.skip("Set QA_SOC_USERNAME and QA_SOC_PASSWORD to run the authenticated smoke test.")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        try:
            page.goto(BASE_URL, wait_until="domcontentloaded", timeout=30_000)
            expect(page.get_by_text("Welcome back", exact=True)).to_be_visible(timeout=20_000)
            page.get_by_label("Username").fill(username)
            page.get_by_label("Password").fill(password)
            page.get_by_role("button", name="Sign In").click()
            expect(page.get_by_role("button", name="Sign out")).to_be_visible(timeout=20_000)
        finally:
            browser.close()
