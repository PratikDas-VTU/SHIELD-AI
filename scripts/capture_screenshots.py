import asyncio
from playwright.async_api import async_playwright
import os
import time

async def capture():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(viewport={'width': 1280, 'height': 800})
        page = await context.new_page()
        
        # Dashboard
        print("Capturing Dashboard...")
        await page.goto('http://localhost:5173/')
        await page.wait_for_timeout(2000)
        await page.screenshot(path='artifacts/dashboard_real.png')
        
        # Explorer
        print("Capturing Explorer...")
        await page.goto('http://localhost:5173/explorer')
        await page.wait_for_timeout(2000)
        await page.screenshot(path='artifacts/explorer_real.png')
        
        # Investigation View
        print("Capturing Investigation...")
        await page.goto('http://localhost:5173/investigate/e2e_scenario_B_phish')
        await page.wait_for_timeout(2000)
        await page.screenshot(path='artifacts/investigation_real.png')
        
        # Artifact Viewer
        print("Capturing Artifacts...")
        await page.goto('http://localhost:5173/artifacts')
        await page.wait_for_timeout(2000)
        await page.screenshot(path='artifacts/artifacts_real.png')
        
        # System Health
        print("Capturing Health...")
        await page.goto('http://localhost:5173/health')
        await page.wait_for_timeout(2000)
        await page.screenshot(path='artifacts/health_real.png')

        await browser.close()
        print("Captures complete. Saved to artifacts/")

if __name__ == "__main__":
    asyncio.run(capture())
