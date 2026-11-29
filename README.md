# CyberShieldAI

AI-Powered Cyber Threat Analyzer Mobile Application

## Overview

CyberShieldAI is an AI-driven cybersecurity mobile application that helps users detect phishing URLs, suspicious messages, malicious files, and security threats using advanced AI analysis.

## Features

* URL Threat Scanner
* Message Analyzer
* File Analyzer
* AI Security Assistant
* Threat Intelligence Dashboard
* Scan History
* Threat Reports

## Technology Stack

* Flutter Mobile App
* Node.js Backend
* MongoDB Atlas
* Firebase Authentication
* Gemini AI API
* Groq API

## Status

Current Phase: Milestone 0 (Foundation, Auth, Backend Core, Security Rules & CI)

Target Launch: December 2026

Project Status: Active

## Continuous Integration (GitHub Actions)

The repository CI workflow (`.github/workflows/ci.yml`) runs three independent jobs on pushes and pull requests with read-only permissions (`contents: read`) and **no production credentials**:

1. **`flutter-ci` (Flutter CI)** — Runs in `mobile-app/` on Flutter `3.44.4`:
   - `flutter pub get`
   - `dart format --output=none --set-exit-if-changed lib test`
   - `flutter analyze`
   - `flutter test`
   - `flutter build apk --debug`
2. **`backend-ci` (Backend CI)** — Runs in `backend/` on Node.js `26`:
   - `npm ci`
   - `npm run typecheck`
   - `npm run build`
   - `npm test` (uses mocked/isolated test doubles; no Atlas or Firebase Admin credentials required)
3. **`firebase-rules-ci` (Firebase Rules CI)** — Runs in `firebase-tests/` with Java `21` LTS, Node.js `26`, and Firebase CLI `15.22.4`:
   - `npm ci`
   - `npm run test:rules` (executes `firestore.rules` and `storage.rules` tests against the local Firebase Emulator Suite; no production Firebase project is modified)

### Running CI Checks Locally

```powershell
# Flutter (from mobile-app/)
flutter pub get
dart format --output=none --set-exit-if-changed lib test
flutter analyze
flutter test
flutter build apk --debug

# Backend (from backend/)
npm ci
npm run typecheck
npm run build
npm test

# Firebase Rules (from firebase-tests/)
npm ci
npm run test:rules
```
