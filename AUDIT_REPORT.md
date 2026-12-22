# RansomTrap-Cybersecurity Repository Audit

**Audit scope:** Complete read-only inspection of the repository structure and implementation

**Audit date:** 2026-12-22

**Repository root:** `C:\Users\GK\RansomTrap-Cybersecurity`

**Application root:** `C:\Users\GK\RansomTrap-Cybersecurity\RansomTrap`

No existing files were modified or deleted, and no commits or pushes were created.

## 1. Project Structure

```text
RansomTrap-Cybersecurity/
|-- .git/
|-- AUDIT_REPORT.md
`-- RansomTrap/
    |-- app.py
    |-- requirements.txt
    |-- .gitignore
    |-- decoy_traps/
    |   |-- !0_budget_2026.xlsx
    |   |-- !0_crypto_keys.pem
    |   `-- !0_passwords.txt
    `-- real_user_files/
        |-- College_Fees_Receipt.pdf
        |-- Final_Project_Report.docx
        `-- Personal_Notes.txt
```

The repository has no separate frontend source directory or separate backend project directory. The Python application, HTML, CSS, and JavaScript are all located in `RansomTrap/app.py`.

### Technology stack

**Backend**

- Python
- Flask
- Flask-CORS
- Gunicorn, declared for deployment
- psutil
- Watchdog
- In-memory application state
- Python daemon threads

**Frontend**

- Embedded HTML
- Embedded CSS
- Vanilla JavaScript
- Browser `fetch()` API
- No package manager
- No frontend framework
- No build or bundler configuration

**Data and storage**

- Local filesystem directories
- Python lists and dictionaries
- No database
- No cache
- No persistent threat or audit storage

**Deployment**

- Flask development server entry point
- Configurable `PORT` environment variable
- Gunicorn listed as a dependency
- No Dockerfile, Procfile, Render configuration, or CI workflow is present in the repository

## 2. Existing Features

### Security dashboard

- Responsive server-rendered dashboard
- Dark application header
- System status banner
- Canary file count
- Protected-file count
- Threat-neutralization counter
- Response-time display
- Decoy trap file listing
- Protected user-file listing
- Real-time security event terminal
- Separate desktop, tablet, and mobile layouts

### Backend API

- `GET /` serves the embedded dashboard.
- `GET /api/data` returns status, logs, decoys, and protected file names.
- `POST /api/attack` starts an asynchronous simulated attack.
- `POST /api/reset` resets the visible status and initializes missing files.

### Canary monitoring

- Creates the decoy and protected-file directories at startup.
- Creates missing decoy files with placeholder text.
- Creates missing protected-file placeholders.
- Starts a Watchdog observer over `decoy_traps`.
- Recognizes modifications to named decoy files.
- Searches running processes for command lines containing `mock_ransomware`.
- Attempts to terminate matching processes.
- Updates status and adds event-log entries after a detection.

### Attack simulation

- Returns success immediately for the attack API call.
- Starts a daemon thread.
- Waits 0.5 seconds.
- Appends `[ENCRYPTED_TEST_PAYLOAD]` to the first decoy file.
- Relies on Watchdog to detect the modification.

### Reset behavior

- Changes the status to `Protected`.
- Calls `init_files()`.
- Adds a reset event to the in-memory log.
- Returns a success response.

### Frontend behavior

- Polls `/api/data` every second.
- Updates threat count and response-time cards.
- Updates the status banner and status tag.
- Renders decoy and protected-file lists.
- Renders logs with basic tag-based colors.
- Calls the attack endpoint from the **Simulate Attack** button.
- Calls the reset endpoint from the **Reset** button.
- Provides a basic loading-free, callback-based UI with no framework dependencies.

## 3. Missing Features

### Detection and response

- Real ransomware detection
- Real protected-file monitoring
- File integrity hashes
- Backup and restore
- Quarantine functionality
- Automatic recovery
- Malware-signature or behavior analysis
- Configurable protected directories
- Configurable decoy names
- Configurable process detection rules
- Verified process ownership
- Parent-process validation
- Process allowlists
- Detection severity levels
- Threat evidence collection

### Security

- Authentication
- Authorization
- API keys or sessions
- CSRF protection
- Rate limiting
- Restricted CORS origins
- Security headers
- HTTPS/TLS configuration
- Secure management of environment variables
- Audit access control
- Process-termination confirmation

### Reliability and operations

- Persistent state
- Persistent event/audit logs
- Database or durable storage
- Health endpoint
- Readiness endpoint
- Metrics endpoint
- Structured logging
- Centralized error reporting
- Graceful Watchdog shutdown
- Startup validation
- Deployment configuration
- Container support
- CI/CD pipeline
- Production test configuration
- Windows service or Linux service support

### Product features

- User accounts
- Multi-project or multi-host support
- Downloadable incident reports
- Threat detail views
- Filtering and searching logs
- Real timestamps with timezone support
- Alert notifications
- Process metadata and command-line evidence
- File-version history
- Quarantine history
- Recovered-file count
- Event export
- Settings screen

### Development and documentation

- README
- Setup and run instructions
- Architecture documentation
- API documentation
- Unit tests
- Integration tests
- End-to-end tests
- Dependency lock or pinned versions
- Environment example file
- Example test files or valid PDF/DOCX assets

## 4. Bugs and Technical Issues

### Critical bugs

#### 1. The attack simulation does not create a recognizable malware process

`POST /api/attack` only appends text to a decoy file. It does not create or execute a process with `mock_ransomware` in the command line.

Consequently, `kill_malicious_process()` normally cannot find a culprit process. It falls back to the fabricated value `PID: 8192`.

#### 2. Reset does not restore file contents

`init_files()` only writes a file when the file does not already exist. It does not:

- Remove the `[ENCRYPTED_TEST_PAYLOAD]` payload
- Restore decoy files to their original content
- Reset the threat counter
- Reset latency
- Reset the last killed PID

The visual status is changed to `Protected`, but decoy files can remain modified.

#### 3. Protected user files are not actually monitored

The Watchdog observer only watches `decoy_traps`.

The application does not:

- Calculate file hashes
- Watch protected files
- Detect protected-file modifications
- Back up protected files
- Quarantine or restore them

The dashboard therefore presents the user assets as verified and safe without supporting integrity monitoring.

#### 4. Threat, PID, and latency values are partly simulated

- Initial latency is a fixed `12.4 ms`.
- Detection latency adds a fixed `11.2 ms`.
- If no process is found, the application reports a hard-coded `PID: 8192`.
- The process count increases even when no process was killed.

These values do not prove a measured or confirmed response.

#### 5. State-changing endpoints are publicly usable

Any client that can reach `/api/attack` or `/api/reset` can invoke process detection, modify a decoy, and alter application state.

There is no authentication or authorization.

### High-priority bugs

#### 6. Multiple Watchdog events can create duplicate detections

Watchdog may report one write as several modification events.

The handler can therefore:

- Increment `threats_killed` multiple times
- Repeatedly log an alert
- Repeatedly search and kill processes

There is no event deduplication or cooldown.

#### 7. Shared state is not thread-safe

The HTTP requests, background attack thread, and Watchdog thread modify shared lists and dictionaries.

There is no lock around:

- `SYSTEM_STATUS`
- `LOGS`
- Threat-count updates
- Log insertion

This is a race-condition risk and can produce inconsistent output.

#### 8. Process matching is overly broad and fragile

The process check depends on finding the text `mock_ransomware` anywhere in a command line.

It does not verify:

- Whether `psutil.Process()` successfully identified the intended process
- Whether the process was still alive
- Whether the process is a child or related process
- Whether the process owns or opened the decoy file
- Whether the kill operation succeeded

#### 9. No persistent state

Restarting the application clears:

- Status
- Threat count
- Last PID
- Latency
- Event log

The application has no database or durable audit trail.

#### 10. Only the `on_modified` Watchdog event is handled

The implementation does not explicitly respond to:

- File creation
- File deletion
- File moves
- Directory renaming
- File replacement

An attack that replaces or renames a file could bypass or complicate detection.

### Medium-priority bugs and issues

#### 11. Startup initialization can overwrite application behavior

`initialize_application()` runs before and after route setup depending on the module loading path.

Calling `init_files()` unconditionally creates or rewrites missing files. It also adds startup logs but does not establish clean and immutable baseline hashes.

#### 12. The observer may not be stopped cleanly

The observer is never stored or shut down on application exit. It is marked as a daemon, but no lifecycle hook or shutdown function exists.

#### 13. Reset and attack requests do not have loading or error handling

The frontend:

- Does not disable buttons during requests
- Does not report HTTP failures
- Assumes every response is valid JSON
- Uses fixed 300 ms delays instead of waiting for a detectable state transition

#### 14. Frontend API data is rendered using `innerHTML`

The decoy names and log messages are inserted using `innerHTML`. This can become unsafe if external or user-controlled values reach the API.

#### 15. Polling causes unnecessary traffic

The dashboard calls `/api/data` every second without event streaming or conditional updates.

#### 16. CORS is unrestricted

`CORS(app)` enables cross-origin access across the application rather than defining a trusted frontend origin.

#### 17. The PDF and DOCX files are invalid placeholders

The `College_Fees_Receipt.pdf` and `Final_Project_Report.docx` files are only 22 bytes of text. They are not valid PDF or DOCX documents.

#### 18. Existing decoy files have already been modified

The password decoy currently contains `[ENCRYPTED_TEST_PAYLOAD]` entries, so the repository does not contain a clean baseline. The decoys therefore demonstrate reset-related problems in the current state.

#### 19. Dependencies are unpinned

`requirements.txt` contains only package names:

- Flask
- flask-cors
- gunicorn
- psutil
- watchdog

No versions or hashes are specified.

#### 20. Gunicorn is absent in the local environment

Gunicorn is declared but was not installed in the audited environment.

#### 21. No test suite exists

There are no unit, integration, API, watcher, or process-control tests.

#### 22. No setup documentation exists

The repository has no README or instructions for installation, configuration, attack simulation, reset behavior, or deployment.

#### 23. Worktree inconsistency

The `.gitignore` excludes `real_user_files/`, PDF files, DOCX files, and `Personal_Notes.txt`, but these files are already tracked in Git. That also means Git ignore changes would not remove those files from future work unless Git tracking is updated intentionally.

### Security concerns

- No authentication
- Unrestricted CORS
- Broad process-kill API behavior
- No confirmation before killing a process
- No command-line sanitization requirements, since no external command is executed
- No process ownership verification
- No security headers
- In-memory state can be modified across all users
- No audit trail or incident integrity protection
- The public API can modify application-visible files

## 5. Frontend/Backend Integration Status

### Integration status: Integrated in a monolithic application

The frontend and backend are integrated successfully for basic operation:

- Flask serves the HTML document at `/`.
- Browser JavaScript uses relative API paths.
- `/api/data` supplies the dashboard state.
- `/api/attack` supplies attack-trigger behavior.
- `/api/reset` supplies reset behavior.
- The application does not require CORS for same-origin frontend/API communication.
- The three major UI sections have corresponding backend data:
  - status
  - decoys and protected files
  - logs

### Integration weaknesses

- There is no API schema or formal contract.
- Frontend polling occurs every second.
- API responses are not versioned.
- Browser code does not handle API errors in a robust way.
- There is no loading, success, or failure feedback.
- The frontend uses fixed delays rather than detecting state transitions.
- Status and threat information is process-wide, not per-user or per-session.
- HTML and JavaScript are embedded in Python, making frontend maintenance and testing difficult.
- Flask-CORS is enabled even though same-origin requests do not require it.
- There is no WebSocket or server-sent-event implementation.

## 6. Recommended Improvements

## Priority 1: Fix core behavior immediately

1. Implement a real decoy reset that restores every decoy to a known baseline.
2. Reset all status fields, including:
   - State
   - Threat count
   - Last PID
   - Latency
3. Launch a clearly labeled simulation process containing `mock_ransomware` or refactor the attack API to produce a verifiable test event.
4. Confirm process termination and only increase the threat count after the kill succeeds.
5. Replace `PID: 8192` and fixed latency values with real measurements or clearly omit unavailable values.
6. Deduplicate Watchdog modifications with a cooldown or per-file event coalescing.
7. Protect shared state with locks.
8. Authenticate state-changing API calls or disable them in production builds.

## Priority 2: Make monitoring accurate

1. Establish SHA-256 or other cryptographic hashes for baseline decoys and protected files.
2. Monitor real user files for modification, deletion, creation, move, and rename events.
3. Create backups before allowing test modifications.
4. Implement quarantine and verified restore logic.
5. Validate process identity and executable details before termination.
6. Add process allowlists and reject unknown or unrelated processes.
7. Distinguish detection events from confirmed termination events.
8. Capture exact timestamps and process metadata in logs.

## Priority 3: Add persistence and observability

1. Use SQLite initially for:
   - Threat events
   - Process metadata
   - File events
   - Reset history
   - Application status
2. Implement structured logging.
3. Add `/health` and `/ready` endpoints.
4. Add metrics for:
   - Events detected
   - Processes terminated
   - Failed kills
   - Duplicate detections
   - Watchdog failures
5. Implement graceful observer startup and shutdown.
6. Add configuration for directories, decoys, polling, and process names.

## Priority 4: Improve security

1. Restrict CORS to an explicit trusted origin.
2. Add authentication and role-based authorization.
3. Add CSRF protection for browser state changes.
4. Add API rate limiting.
5. Add security headers.
6. Enforce HTTPS in production.
7. Make process termination a confirmed administrative action.
8. Run attacks inside a controlled sandbox or isolated test environment.

## Priority 5: Improve frontend maintainability

1. Move HTML into `templates/index.html`.
2. Move CSS into `static/css/app.css`.
3. Move JavaScript into `static/js/app.js`.
4. Replace innerHTML log rendering with DOM APIs or framework-safe escaping.
5. Add explicit API success and error handling.
6. Replace fixed 300 ms UI delays with polling or server-sent events.
7. Consider WebSockets or Server-Sent Events for real-time updates.
8. Add loading and disabled states to attack/reset buttons.
9. Add clear development-versus-simulation labeling.

## Priority 6: Improve testing and deployment

1. Add unit tests for:
   - File initialization
   - Reset behavior
   - Process matching
   - PID validation
   - Watchdog events
   - API responses
2. Add integration tests for attack and reset flows.
3. Add mock-process tests without terminating real system processes.
4. Pin package versions in `requirements.txt`.
5. Add `.env.example`.
6. Add a README with setup and usage instructions.
7. Add a health check for deployment.
8. Add Docker or an appropriate deployment configuration.
9. Add CI to run tests and dependency checks.

## Priority 7: Improve assets and presentation

1. Replace the placeholder text PDF with a valid test PDF.
2. Replace the placeholder text DOCX with a valid test DOCX.
3. Replace or clearly label the placeholder XLSX and PEM files.
4. Remove attack payload remnants from decoys.
5. Add a prominent test/simulation warning to the dashboard.
6. Avoid claiming `100% SAFE` or verified protection until integrity monitoring is implemented.

## Suggested files to modify in a future implementation phase

- `RansomTrap/app.py`
  - Reset logic
  - Watchdog monitoring
  - Process handling
  - API behavior
  - Thread safety
  - Persistence
  - Configuration
  - Frontend/API integration
- `RansomTrap/requirements.txt`
  - Pin dependency versions
  - Add test or database dependencies if needed
- `RansomTrap/.gitignore`
  - Clarify tracked application assets
  - Ignore runtime databases and logs
- `RansomTrap/decoy_traps/*`
  - Restore clean decoy baselines
- `RansomTrap/real_user_files/*`
  - Replace placeholders with valid or clearly labeled test assets

## Suggested new files

- `README.md`
- `RansomTrap/config.py`
- `RansomTrap/models.py`
- `RansomTrap/templates/index.html`
- `RansomTrap/static/css/app.css`
- `RansomTrap/static/js/app.js`
- `tests/test_app.py`
- `tests/test_watcher.py`
- `.env.example`
- `.github/workflows/python-tests.yml`
- `Dockerfile` or deployment-specific configuration

## Overall assessment

RansomTrap-Cybersecurity is a small, monolithic Flask prototype that demonstrates a dashboard and a basic canary-file concept. The frontend and backend are technically connected through the same Flask process and REST-style endpoints.

The current implementation is not yet a reliable ransomware-defense system. The most important work is to remove fabricated values, implement complete reset behavior, verify process termination, monitor protected files with integrity checks, and secure the state-changing APIs before expanding the dashboard or adding deployment features.
