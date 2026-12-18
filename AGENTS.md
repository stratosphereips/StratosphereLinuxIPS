# AGENTS.md

## 1. Project Overview

- Entry point: `slips.py`
  - Starts the main process
  - Spawns modules
  - Supports interactive and daemon modes

- Core code directories:
  - `slips/`
  - `slips_files/`
  - `managers/`

- Detection modules:
  - Located in `modules/`
  - Must implement `IModule` from:
    `slips_files/common/abstracts/module.py`

- Configuration:
  - Main file: `config/slips.yaml`

- Tests:
  - Located in `tests/`
  - Includes unit and integration tests

- Documentation:
  - Located in `docs/`
  - Contribution guide: `docs/contributing.md`

- UI / tools:
  - `SlipsWeb/`
  - `webinterface/`
  - `webinterface.sh`
  - `kalipso.sh`

- Repository root:
  - All commands MUST be executed from `StratosphereLinuxIPS/`

---

## 2. Build and Run

### to run slips locally
./slips.py -e 1 -f dataset/test7-malicious.pcap -o output_dir

### Build Docker image
docker build --no-cache -t slips -f docker/Dockerfile .

- If networking fails:

docker build --network=host --no-cache -t slips -f docker/Dockerfile .

### Run Docker container
docker run -it --rm --net=host slips

## 3. Code Style Rules

These rules MUST be followed:

- No trailing whitespace
- File must end with a newline
- Docstring must be the first statement in a file (if present)
- Avoid using environment variables, use variables from slips/config.yaml instead.
- Use type annotations for all functions and methods parameters and return types.
- Use utils.start_thread whenever you need to start a new thread.
- Make sure no added redis keys grow unbounded or without a TTL
- if cleanup of redis keys is to be done, do it in the cleanup mixing of the redis database
- shutdown related logic should be put in the process_manager/, not in main.
- always use modules/supported_module_names.py instead of hardcoding module names.
- when creating a new branch use the following format: my_name/fix_x.
- be brief and avoid being verbose with comments in the code, .yml files, Dockerfiles etc. unless absolutely necessary.
- Evidence descriptions must state observed facts and detection reasons. Omit recurring disclaimers about benign explanations, proof of attack or unconfirmed exploitation; document detector limitations in docs/.
- any comments added to describe parameters in slips.yaml should be user friendly and not so technical.
- use type hinting.
- Each class, module, and function must have a single, clearly defined responsibility.
- Avoid mixing unrelated concerns or introducing methods that do not directly support the component's primary responsibility.
- If a component has multiple reasons to change, split its responsibilities into cohesive, loosely coupled components. Avoid overengineering.
- Manager classes should be created in Main.__init__
- if a function needs something from sqlite or redis DB, it has to a wrapper from the database manager. never read or write databases directly from a module.
- confirm that there's nothing you can use from the database manager before adding new functions.
- modules shouldn't create and use their own databases, instead, have all the creation/usage of databases inside the databases/ dir. so that other modules can access that db if they need to
- module names should follow the format: X_doer. e.g http_analyzer, brute_force_detector, etc.
- when a generated function is too long, split it into shorter helpers.
- when a module is too long, and contains logic that can be grouped together in a helper class, do it. like exporting_alerts module, it has idmef, slack and stix exporter helpers.
- ConfigParser() should only have value read from slips.yaml. not custom ones added and changed by slips at runtime. you can use redis for custom runtime values instead.
- Add or modify unit tests only when they verify meaningful functionality, business logic, or non-trivial edge cases.
- Avoid trivial, redundant, or implementation-detail tests; remove existing tests that provide no meaningful behavioral coverage.
- .add_argument() should only be called from arg_parser. don't call it from functions somewhere else then import it in arg_parser.py. all args should be hardcoded in arg_parser.py.
- never check for arguments using their hardcoded names e.g ""--stopdaemon"}" in self.args, always use their attributes instead e.g. self.args.stopdaemon.
- all function names must start with a verb unless absolutely necessary
- prefer regular if-else statements over multiline conditional expressions
- When writing or refactoring code, rename vague names in the code you touch without being asked (e.g. group, data, info, item, process, handle): a variable or class name must say exactly what it holds, and a function name what it does, in plain everyday words, even if the name gets long (e.g. `data` -> `blocked_ips`, `process()` -> `save_alert_to_file()`); apply each rename to all its uses, comments, docstrings, tests and docs.
- Never create a new dataclass if an existing one can be used. check the codebase first.
- use convert_to_flow_obj() instead of using raw flow dictionaries

### Core performance:
- Core capture, parsing, profiling and routing throughput takes priority over detection features.
- Keep detection, correlation and expensive processing in module workers.
- Keep essential core integration minimal; do not add detection-specific lookups, scans or waits to the core flow path.
- Slower modules must not block the core. Bound their memory and queued work to avoid exhausting shared resources.
- Verify core throughput when changing core integration for a module.

### PRs
- every PR you open should have a list of Problems and how this PR solves them in the PR description. list every problem, What was wrong before this PR, How this PR solves it, and where.
-


### Paths:
- NEVER use absolute paths
- ALWAYS use relative paths
### Files:
- If a non-debug file is created → MUST be added with git add
### Documentation:
If a feature is added → MUST update relevant docs in docs/
### Functions:
- Every new function MUST include a docstring
Docstrings MUST include:
- Short description, don't use robotic english, use a tone similar to what's used in ISQLite class docstring. document the "why" if applicable.
- Parameters (if applicable)
- Return value (if applicable). if the return value is None, it should not be explicitly stated in the docstring, just add it as a type annotation.
- newly added functions in database_manager.py should never have a docstring, and should always have (*args, **kwargs) as args and should always forward these (*args, **kwargs) to the function it calls.
- the database manager's role is a facade, which forwards code to other databases (e.g self.rdb, self.sqlite etc.). the only allowed code implementations in the database manager's functions is code that requires passing the output of one database to another, like this function set_evidence(), which uses the rdb to decide whether to use sqlite or not.
- use descriptive variable names instead of generic ones, and preferably start functions' names with a verb.

## 4. Testing
- Canonical test runner
tests/run_all_tests.sh

## 5. Unit Test Update Workflow

When instructed to "update unit tests", follow EXACTLY:

Step 1 — Run tests
python3 -m pytest tests/unit/ \
  --ignore="tests/integration_tests" \
  -n 7 -p no:warnings -vvvv -s

Step 2 — Identify failures
Collect ALL failing tests

Step 3 — Fix tests
Update failing tests ONE BY ONE
Do NOT batch fixes

Step 4 — Add missing tests for new files
For every new source file in the branch, evaluate if unit tests are needed, then:

- Mirror its directory under tests/unit/

- Create file:
test_<filename>.py
- Add unit tests for that file

Step 5 — Add tests for new functions
- Identify functions added in this branch (not in origin/develop)
- Add unit tests for each new function

Step 6 — Test structure rules
- MUST use @pytest.mark.parametrize when applicable

EACH test MUST:
Start with object creation using module_factory

Step 7 — Re-run tests
Run the same pytest command again
Ensure ALL tests pass

Step 8 — Git tracking
If new test files were created → run:
git add <files>

Step 9 — Failure fallback
If tests are still failing and cannot be fixed:
STOP
Report the issue

## 6. Custom Instructions
ALSO apply rules from:
private/AGENTS.md

If conflicts occur:
Prefer private/AGENTS.md
