import hashlib
import io
import json
import subprocess
import urllib.error
from pathlib import Path

import pytest
import yaml

from scripts.ai_repair import (
    CANDIDATE_COMMIT_MESSAGE,
    GeminiResult,
    GIT_TIMEOUT_SECONDS,
    MAX_OUTPUT_TOKENS,
    MAX_REPAIR_PROMPT_TOKENS,
    MAX_REPAIR_TOTAL_TOKENS,
    MODEL,
    RepairError,
    apply_patch_file,
    call_gemini,
    create_candidate_commit,
    ensure_tracked_file,
    generate_patch,
    get_repair_token_budget,
    get_validation_diagnostics,
    git,
    load_previous_attempt_context,
    main as repair_main,
    prepare_pr_body,
    redact_secrets,
    read_exact_text,
    read_source_context,
    resolve_relative_path,
    strict_json_loads,
    validate_patch_manifest,
    validate_patch_text,
    validate_proposal,
    validate_usage_history,
    verify_diff,
)


@pytest.mark.parametrize(
    "sample",
    [
        "GEMINI_API_KEY=EXAMPLE_GEMINI_SECRET_123456",
        "AWS_SECRET_ACCESS_KEY=EXAMPLE_AWS_SECRET_123456",
        "GITHUB_TOKEN=EXAMPLE_GITHUB_TOKEN_123456",
        'GEMINI_API_KEY="EXAMPLE_GEMINI_SECRET_123456"',
        "Authorization: Bearer example_bearer_token_123456",
        "https://example.com/?access_token=example_access_token_123456",
        (
            "-----BEGIN " + "PRIVATE KEY-----\n"
            "EXAMPLE_PRIVATE_KEY_CONTENT\n"
            "-----END " + "PRIVATE KEY-----"
        ),
    ],
)
def test_redact_secrets_removes_known_secret_formats(sample):
    result = redact_secrets(sample)
    assert "[REDACTED]" in result
    assert "EXAMPLE_" not in result
    assert "example_bearer_token" not in result
    assert "example_access_token" not in result


def test_redact_secrets_preserves_quoted_assignment_syntax():
    result = redact_secrets('GEMINI_API_KEY="EXAMPLE_GEMINI_SECRET_123456"')

    assert result == 'GEMINI_API_KEY="[REDACTED]"'


def test_redact_secrets_preserves_non_secret_text():
    sample = "The application starts successfully on port 8000."

    assert redact_secrets(sample) == sample


def create_git_repo(path):
    path.mkdir()
    subprocess.run(["git", "init", str(path)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(path), "config", "user.name", "SecureShip Test"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    app_dir = path / "app"
    app_dir.mkdir()
    source_file = app_dir / "example.py"
    source_file.write_text("value = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app/example.py"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "commit", "-m", "initial"],
        check=True,
        capture_output=True,
    )
    return source_file


def sample_usage(attempt, prompt_tokens=None, output_tokens=None, total_tokens=None):
    return {
        "attempt": attempt,
        "model": "gemini-3.5-flash-lite",
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
        "api_status": "success",
        "repair_outcome": "usage-recorded",
    }


def test_resolve_relative_path_accepts_valid_repository_path(tmp_path):
    repo = tmp_path / "repo"
    target = repo / "app" / "example.py"
    target.parent.mkdir(parents=True)
    target.write_text("value = 1\n", encoding="utf-8")

    assert resolve_relative_path("app/example.py", repo) == target.resolve()


@pytest.mark.parametrize(
    "path_text",
    [
        "../../outside.py",
        "app/../outside.py",
        "app/./example.py",
        "app//example.py",
        r"app\..\outside.py",
        r"C:\outside.py",
        "C:/outside.py",
    ],
)
def test_resolve_relative_path_rejects_unsafe_paths(tmp_path, path_text):
    repo = tmp_path / "repo"
    repo.mkdir()

    with pytest.raises(RepairError, match="safe relative path"):
        resolve_relative_path(path_text, repo)


def test_resolve_relative_path_rejects_absolute_path(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    with pytest.raises(RepairError, match="safe relative path"):
        resolve_relative_path(str(tmp_path / "outside.py"), repo)


def test_resolve_relative_path_rejects_paths_outside_repository_root(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("outside\n", encoding="utf-8")
    try:
        (repo / "linked.py").symlink_to(outside)
    except OSError:
        pytest.skip("File symlinks are unavailable")

    with pytest.raises(RepairError, match="symbolic link|outside the permitted root"):
        resolve_relative_path("linked.py", repo)


def test_ensure_tracked_file_rejects_symlink_outside_repository(tmp_path):
    repo = tmp_path / "repo"
    create_git_repo(repo)
    outside = tmp_path / "outside.py"
    outside.write_text("outside\n", encoding="utf-8")
    link = repo / "app" / "outside.py"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("File symlinks are unavailable")
    git(repo, "add", "app/outside.py")

    with pytest.raises(RepairError, match="symbolic link"):
        ensure_tracked_file(repo, "app/outside.py")


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (
            {"path": "../outside.py", "content": "value = 1\n"},
            "outside the repair allowlist",
        ),
        (
            {"path": "/outside.py", "content": "value = 1\n"},
            "outside the repair allowlist",
        ),
        (
            {"path": "app/../outside.py", "content": "value = 1\n"},
            "outside the repair allowlist",
        ),
        (
            {"path": "app\\..\\outside.py", "content": "value = 1\n"},
            "outside the repair allowlist",
        ),
        (
            {"path": "C:/outside.py", "content": "value = 1\n"},
            "outside the repair allowlist",
        ),
        (
            {"path": ["app/example.py"], "content": "value = 1\n"},
            "paths and contents must be strings",
        ),
        (
            {
                "path": "app/example.py",
                "content": "value = 1\n",
                "command": "git checkout",
            },
            "only path and content",
        ),
    ],
)
def test_validate_proposal_rejects_malformed_or_unsafe_path_metadata(change, error):
    with pytest.raises(RepairError, match=error):
        validate_proposal({"summary": "Repair.", "changes": [change]})


def test_prepare_pr_body_writes_to_runner_temp_only(tmp_path, monkeypatch):
    summary_path = tmp_path / "summary.txt"
    summary_path.write_text("Correct the value.", encoding="utf-8")
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    monkeypatch.setenv("RUNNER_TEMP", str(runner_temp))
    prepare_pr_body(summary_path, "123")

    body = (runner_temp / "ai-repair-summary.md").read_text(encoding="utf-8")
    assert "Failure run: #123" in body
    assert r"Correct the value\." in body


def test_prepare_pr_body_rejects_symlink_output(tmp_path, monkeypatch):
    summary_path = tmp_path / "summary.txt"
    summary_path.write_text("Correct the value.", encoding="utf-8")
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    monkeypatch.setenv("RUNNER_TEMP", str(runner_temp))
    outside = tmp_path / "outside.md"
    outside.write_text("do not overwrite", encoding="utf-8")
    try:
        (runner_temp / "ai-repair-summary.md").symlink_to(outside)
    except OSError:
        pytest.skip("File symlinks are unavailable")

    with pytest.raises(RepairError, match="symbolic link"):
        prepare_pr_body(summary_path, "123")


@pytest.mark.parametrize(
    "extra_args",
    [
        ["arbitrary.patch"],
        ["--summary-file", "arbitrary.txt"],
        ["--manifest-file", "arbitrary.json"],
        ["--pr-body", "arbitrary.md"],
    ],
)
def test_apply_patch_cli_rejects_caller_selected_artifact_paths(
    tmp_path, monkeypatch, extra_args
):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setattr(
        "scripts.ai_repair.sys.argv",
        [
            "ai_repair.py",
            "--repo", "target",
            "--apply-patch",
            *extra_args,
        ],
    )

    with pytest.raises(SystemExit) as error:
        repair_main()
    assert error.value.code == 2


def test_apply_patch_cli_preserves_valid_patch_application(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = workspace / "target"
    source_file = create_git_repo(repo)
    source_sha = git(repo, "rev-parse", "HEAD")
    output_dir = workspace / "repair-artifact"
    proposal = {
        "summary": "Correct the value.",
        "changes": [{"path": "app/example.py", "content": "value = 2\n"}],
    }
    generate_patch(
        repo, output_dir, proposal, "123", source_sha, source_sha, 1, [sample_usage(1)]
    )
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv("FAILED_RUN_ID", "123")
    monkeypatch.setenv("FAILED_SOURCE_SHA", source_sha)
    monkeypatch.setenv("VALIDATED_BASE_SHA", source_sha)
    monkeypatch.setenv("REPAIR_ATTEMPT", "1")
    monkeypatch.setenv("RUNNER_TEMP", str(runner_temp))
    monkeypatch.setattr(
        "scripts.ai_repair.sys.argv",
        [
            "ai_repair.py",
            "--repo",
            "target",
            "--apply-patch",
            "--pr-body",
        ],
    )

    assert repair_main() == 0

    assert source_file.read_text(encoding="utf-8") == "value = 2\n"
    body = (runner_temp / "ai-repair-summary.md").read_text(encoding="utf-8")
    assert "Failure run: #123" in body


def test_apply_patch_cli_rejects_symlinked_fixed_artifact(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = workspace / "target"
    create_git_repo(repo)
    source_sha = git(repo, "rev-parse", "HEAD")
    artifact_dir = workspace / "repair-artifact"
    artifact_dir.mkdir()
    outside_patch = tmp_path / "outside.patch"
    outside_patch.write_text("untrusted patch\n", encoding="utf-8")
    try:
        (artifact_dir / "repair.patch").symlink_to(outside_patch)
    except OSError:
        pytest.skip("File symlinks are unavailable")

    monkeypatch.chdir(workspace)
    monkeypatch.setenv("FAILED_RUN_ID", "123")
    monkeypatch.setenv("FAILED_SOURCE_SHA", source_sha)
    monkeypatch.setenv("VALIDATED_BASE_SHA", source_sha)
    monkeypatch.setenv("REPAIR_ATTEMPT", "1")
    monkeypatch.setattr(
        "scripts.ai_repair.sys.argv",
        ["ai_repair.py", "--repo", "target", "--apply-patch"],
    )

    with pytest.raises(RepairError, match="symbolic link"):
        repair_main()


def test_git_reports_timeout_as_repair_error(monkeypatch, tmp_path):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(["git"], GIT_TIMEOUT_SECONDS)

    monkeypatch.setattr("scripts.ai_repair.subprocess.run", timeout)

    with pytest.raises(RepairError, match="Git command timed out"):
        git(tmp_path, "status")


def test_validate_patch_manifest_binds_patch_to_failed_source_and_run(tmp_path):
    patch = "diff --git a/app/example.py b/app/example.py\n"
    summary = "Correct the value."
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "attempt": 1,
                "base_sha": "a" * 40,
                "failed_run_id": "123",
                "patch_sha256": hashlib.sha256(patch.encode("utf-8")).hexdigest(),
                "schema_version": 3,
                "source_sha": "a" * 40,
                "summary_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
                "usage_history": [sample_usage(1)],
            }
        ),
        encoding="utf-8",
    )

    validate_patch_manifest(manifest_path, patch, summary, "a" * 40, "123", "a" * 40, 1)

    with pytest.raises(RepairError, match="different failed source"):
        validate_patch_manifest(
            manifest_path, patch, summary, "b" * 40, "123", "a" * 40, 1
        )
    with pytest.raises(RepairError, match="different failed workflow run"):
        validate_patch_manifest(
            manifest_path, patch, summary, "a" * 40, "456", "a" * 40, 1
        )
    with pytest.raises(RepairError, match="different validated base"):
        validate_patch_manifest(
            manifest_path, patch, summary, "a" * 40, "123", "b" * 40, 1
        )
    with pytest.raises(RepairError, match="different repair attempt"):
        validate_patch_manifest(
            manifest_path, patch, summary, "a" * 40, "123", "a" * 40, 2
        )
    with pytest.raises(RepairError, match="digest"):
        validate_patch_manifest(
            manifest_path,
            patch + "tampered",
            summary,
            "a" * 40,
            "123",
            "a" * 40,
            1,
        )
    with pytest.raises(RepairError, match="summary does not match"):
        validate_patch_manifest(
            manifest_path,
            patch,
            "A different summary.",
            "a" * 40,
            "123",
            "a" * 40,
            1,
        )


def test_generate_patch_writes_source_and_digest_manifest(tmp_path):
    repo = tmp_path / "repo"
    source_file = create_git_repo(repo)
    source_sha = git(repo, "rev-parse", "HEAD")
    output_dir = tmp_path / "repair-output"
    proposal = {
        "summary": "Correct the value.",
        "changes": [{"path": "app/example.py", "content": "value = 2\n"}],
    }

    assert generate_patch(
        repo, output_dir, proposal, "123", source_sha, source_sha, 1, [sample_usage(1)]
    )

    patch = read_exact_text(output_dir / "repair.patch")
    manifest_path = output_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    summary = read_exact_text(output_dir / "summary.txt")
    assert manifest["source_sha"] == source_sha
    assert manifest["base_sha"] == source_sha
    assert manifest["attempt"] == 1
    assert manifest["failed_run_id"] == "123"
    assert manifest["patch_sha256"] == hashlib.sha256(patch.encode("utf-8")).hexdigest()
    assert manifest["summary_sha256"] == hashlib.sha256(summary.encode("utf-8")).hexdigest()
    validate_patch_manifest(
        manifest_path, patch, summary, source_sha, "123", source_sha, 1
    )
    assert source_file.read_text(encoding="utf-8") == "value = 1\n"


def test_apply_patch_file_checks_manifest_and_exact_changed_paths(tmp_path):
    repo = tmp_path / "repo"
    source_file = create_git_repo(repo)
    source_sha = git(repo, "rev-parse", "HEAD")
    output_dir = tmp_path / "repair-output"
    proposal = {
        "summary": "Correct the value.",
        "changes": [{"path": "app/example.py", "content": "value = 2\n"}],
    }
    generate_patch(
        repo, output_dir, proposal, "123", source_sha, source_sha, 1, [sample_usage(1)]
    )

    changed_paths = apply_patch_file(
        repo,
        output_dir / "repair.patch",
        output_dir / "summary.txt",
        output_dir / "manifest.json",
        source_sha,
        "123",
        source_sha,
        1,
    )

    assert changed_paths == {"app/example.py"}
    assert source_file.read_text(encoding="utf-8") == "value = 2\n"


def test_apply_patch_file_rejects_checkout_at_a_different_base(tmp_path):
    repo = tmp_path / "repo"
    source_file = create_git_repo(repo)
    base_sha = git(repo, "rev-parse", "HEAD")
    output_dir = tmp_path / "repair-output"
    proposal = {
        "summary": "Correct the value.",
        "changes": [{"path": "app/example.py", "content": "value = 2\n"}],
    }
    generate_patch(
        repo, output_dir, proposal, "123", base_sha, base_sha, 1, [sample_usage(1)]
    )
    source_file.write_text("value = 3\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "app/example.py"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "advance base"],
        check=True,
        capture_output=True,
    )

    with pytest.raises(RepairError, match="does not match the validated base SHA"):
        apply_patch_file(
            repo,
            output_dir / "repair.patch",
            output_dir / "summary.txt",
            output_dir / "manifest.json",
            base_sha,
            "123",
            base_sha,
            1,
        )


def test_candidate_commit_is_deterministic_for_same_patched_tree(tmp_path):
    repo = tmp_path / "repo"
    source_file = create_git_repo(repo)
    base_sha = git(repo, "rev-parse", "HEAD")
    clone = tmp_path / "clone"
    subprocess.run(
        ["git", "clone", "--quiet", str(repo), str(clone)],
        check=True,
        capture_output=True,
    )
    clone_source_file = clone / "app" / "example.py"
    source_file.write_text("value = 2\n", encoding="utf-8")
    clone_source_file.write_text("value = 2\n", encoding="utf-8")
    commit_date = "2026-12-08T07:25:00Z"

    first_sha = create_candidate_commit(repo, base_sha, commit_date)
    second_sha = create_candidate_commit(clone, base_sha, commit_date)

    assert first_sha == second_sha
    assert git(repo, "rev-parse", "HEAD") == base_sha
    assert git(clone, "rev-parse", "HEAD") == base_sha
    assert git(repo, "show", "-s", "--format=%s", first_sha) == CANDIDATE_COMMIT_MESSAGE
    assert git(repo, "show", "-s", "--format=%P", first_sha) == base_sha
    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "repair", first_sha],
        check=True,
        capture_output=True,
    )
    assert git(repo, "rev-parse", "HEAD") == first_sha
    assert git(repo, "status", "--porcelain") == ""


def test_candidate_commit_cli_writes_github_step_output(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    source_file = create_git_repo(repo)
    base_sha = git(repo, "rev-parse", "HEAD")
    source_file.write_text("value = 2\n", encoding="utf-8")
    output_path = tmp_path / "github-output"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    monkeypatch.setattr(
        "scripts.ai_repair.sys.argv",
        [
            "ai_repair.py",
            "--repo",
            "repo",
            "--candidate-commit",
            "--base-sha",
            base_sha,
            "--commit-date",
            "2026-12-08T07:25:00Z",
        ],
    )

    assert repair_main() == 0

    output = output_path.read_text(encoding="utf-8")
    assert output.startswith("candidate_sha=")
    candidate_sha = output.split("=", 1)[1].strip()
    assert len(candidate_sha) == 40
    assert git(repo, "show", "-s", "--format=%P", candidate_sha) == base_sha


def test_retry_workflow_is_bounded_and_gates_pr_on_a_passing_candidate():
    workflow_path = (
        Path(__file__).resolve().parents[1]
        / ".github"
        / "workflows"
        / "ai-repair.yml"
    )
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]

    assert set(f"generate_{attempt}" for attempt in range(1, 4)) <= set(jobs)
    assert set(f"validate_{attempt}" for attempt in range(1, 4)) <= set(jobs)
    assert "needs.prepare_base.outputs.base_sha" in str(jobs["generate_1"])

    for attempt in range(1, 4):
        generate = jobs[f"generate_{attempt}"]
        validate = jobs[f"validate_{attempt}"]
        assert generate["runs-on"] == "ubuntu-latest"
        assert validate["runs-on"] == "ubuntu-latest"
        assert validate["if"] == (
            f"needs.generate_{attempt}.outputs.repair_ready == 'true'"
        )
        validate_steps = {step["name"]: step for step in validate["steps"]}
        assert {
            "Apply and validate patch scope",
            "Build repair Docker image",
            "Install repair dependencies",
            "Run repair tests",
            "Verify candidate integrity",
        } <= set(validate_steps)
        assert not any(
            "GEMINI_API_KEY" in str(step.get("env", {}))
            for step in validate["steps"]
        )

        if attempt > 1:
            assert f"needs.validate_{attempt - 1}.outputs.retryable" in generate["if"]

    create_pr = jobs["create_pr"]
    assert create_pr["if"] == "needs.select_candidate.outputs.passed == 'true'"
    assert "select_candidate" in create_pr["needs"]
    assert "needs.select_candidate.outputs.attempt" in str(create_pr)
    assert "git push --set-upstream origin \"$BRANCH_NAME\"" in str(create_pr)
    assert "--base main" in str(create_pr)
    assert "merge" not in str(create_pr).lower()


def test_get_validation_diagnostics_bounds_and_redacts_selected_steps(monkeypatch):
    seen = []
    monkeypatch.setattr(
        "scripts.ai_repair.get_json",
        lambda url, token: {
            "jobs": [
                {
                    "id": 42,
                    "name": "Validate attempt 1",
                    "steps": [
                        {"name": "Run repair tests", "number": 7},
                        {"name": "Build repair Docker image", "number": 8},
                    ],
                }
            ]
        },
    )
    monkeypatch.setattr(
        "scripts.ai_repair.github_request",
        lambda url, token: b"test archive",
    )

    def extract(archive, job_id, job_name, step_number):
        seen.append((job_id, job_name, step_number))
        return "AssertionError: GEMINI_API_KEY=EXAMPLE_GEMINI_SECRET_123456"

    monkeypatch.setattr("scripts.ai_repair.extract_log_text", extract)

    diagnostics = get_validation_diagnostics(
        "owner/repo",
        "999",
        1,
        ["Run repair tests", "Build repair Docker image"],
        "read-token",
    )

    assert seen == [
        (42, "Validate attempt 1", 7),
        (42, "Validate attempt 1", 8),
    ]
    assert "AssertionError" in diagnostics
    assert "[REDACTED]" in diagnostics
    assert "EXAMPLE_GEMINI_SECRET" not in diagnostics


def test_get_validation_diagnostics_rejects_non_retryable_step(monkeypatch):
    monkeypatch.setattr(
        "scripts.ai_repair.get_json",
        lambda *args: pytest.fail("A non-retryable step must be rejected before API access"),
    )

    with pytest.raises(RepairError, match="not eligible for a retry"):
        get_validation_diagnostics(
            "owner/repo",
            "999",
            1,
            ["Apply and validate patch scope"],
            "read-token",
        )


def test_load_previous_attempt_context_binds_prior_artifact_and_diagnostics(
    tmp_path, monkeypatch
):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = workspace / "target"
    create_git_repo(repo)
    base_sha = git(repo, "rev-parse", "HEAD")
    previous_artifact = workspace / "previous-artifact"
    proposal = {
        "summary": "Correct the value.",
        "changes": [{"path": "app/example.py", "content": "value = 2\n"}],
    }
    generate_patch(
        repo,
        previous_artifact,
        proposal,
        "123",
        base_sha,
        base_sha,
        1,
        [sample_usage(1, 100, 25, 125)],
    )
    monkeypatch.setattr(
        "scripts.ai_repair.get_validation_diagnostics",
        lambda *args: "AssertionError: expected 2, received 1",
    )

    retry_context, usage_history = load_previous_attempt_context(
        workspace,
        "owner/repo",
        "456",
        "123",
        base_sha,
        base_sha,
        2,
        ["Run repair tests"],
        "read-token",
    )

    assert "Previous attempt summary" in retry_context
    assert "diff --git a/app/example.py" in retry_context
    assert "AssertionError: expected 2, received 1" in retry_context
    assert usage_history == [sample_usage(1, 100, 25, 125)]


def test_call_gemini_reports_network_errors(monkeypatch):
    def fail_request(*args, **kwargs):
        raise OSError("network unavailable")

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fail_request)

    result = call_gemini("test-api-key", "Run tests", "", "")

    assert result.proposal is None
    assert "network error or timeout" in result.error
    assert result.usage["api_status"] == "failed"
    assert result.usage["repair_outcome"] == "api-request-failed"


def test_call_gemini_reports_bounded_redacted_http_error(monkeypatch):
    api_key = "test-api-key-secret-value"
    error_body = json.dumps(
        {
            "error": {
                "code": 400,
                "message": (
                    f"Invalid request using {api_key}; "
                    "GITHUB_TOKEN=EXAMPLE_GITHUB_TOKEN_123456. "
                    + ("detail " * 200)
                ),
            }
        }
    ).encode("utf-8")
    requests = []

    def fail_request(request, timeout):
        requests.append(request)
        raise urllib.error.HTTPError(
            request.full_url,
            400,
            "Bad Request",
            None,
            fp=io.BytesIO(error_body),
        )

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fail_request)

    result = call_gemini(api_key, "Run tests", "failure", "source")

    assert result.proposal is None
    assert result.usage["api_status"] == "failed"
    assert "Gemini countTokens request failed with HTTP 400" in result.error
    assert "Invalid request using [REDACTED]" in result.error
    assert api_key not in result.error
    assert "EXAMPLE_GITHUB_TOKEN_123456" not in result.error
    assert len(result.error) < 700
    assert len(requests) == 1


def test_call_gemini_records_actual_usage_metadata(monkeypatch):
    proposal = {"summary": "Correct the value.", "changes": []}
    responses = [
        {"totalTokens": 100},
        {
            "candidates": [
                {"content": {"parts": [{"text": json.dumps(proposal)}]}}
            ],
            "usageMetadata": {
                "promptTokenCount": 103,
                "candidatesTokenCount": 17,
                "totalTokenCount": 120,
            },
        },
    ]
    requests = []

    def fake_request(request, timeout):
        requests.append(request)
        return io.BytesIO(json.dumps(responses.pop(0)).encode("utf-8"))

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fake_request)

    result = call_gemini("test-api-key", "Run tests", "failure", "source")

    assert result.proposal == proposal
    assert result.usage["prompt_tokens"] == 103
    assert result.usage["output_tokens"] == 17
    assert result.usage["total_tokens"] == 120
    assert result.usage["api_status"] == "success"
    assert result.usage["repair_outcome"] == "proposal-returned"
    assert len(requests) == 2
    assert requests[0].full_url.endswith(":countTokens")
    assert requests[1].full_url.endswith(":generateContent")
    count_body = json.loads(requests[0].data)
    generation_body = json.loads(requests[1].data)
    assert set(count_body) == {"generateContentRequest"}
    count_generation_body = count_body["generateContentRequest"]
    assert count_generation_body == {
        "model": f"models/{MODEL}",
        **generation_body,
    }
    assert set(generation_body) == {
        "systemInstruction",
        "contents",
        "generationConfig",
    }
    assert "model" not in generation_body
    assert generation_body["systemInstruction"]["parts"][0]["text"]
    assert generation_body["contents"][0]["parts"][0]["text"]
    assert generation_body["generationConfig"]["maxOutputTokens"] == MAX_OUTPUT_TOKENS


@pytest.mark.parametrize("model", [None, "", "invalid/model"])
def test_call_gemini_rejects_missing_or_invalid_model(monkeypatch, model):
    def unexpected_request(*args, **kwargs):
        pytest.fail("Gemini must not be called with a missing or invalid model")

    monkeypatch.setattr("scripts.ai_repair.MODEL", model)
    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", unexpected_request)

    result = call_gemini("test-api-key", "Run tests", "failure", "source")

    assert result.proposal is None
    assert "model name is invalid" in result.error
    assert result.usage["api_status"] == "failed"
    assert result.usage["repair_outcome"] == "api-request-failed"


@pytest.mark.parametrize(
    ("usage_metadata", "expected_error"),
    [
        (
            {
                "promptTokenCount": 100,
                "candidatesTokenCount": MAX_OUTPUT_TOKENS + 1,
                "totalTokenCount": MAX_OUTPUT_TOKENS + 101,
            },
            "output token limit",
        ),
        (
            {
                "promptTokenCount": 100,
                "candidatesTokenCount": 100,
                "totalTokenCount": MAX_REPAIR_TOTAL_TOKENS + 1,
            },
            "repair token budget",
        ),
    ],
)
def test_call_gemini_rejects_response_over_actual_usage_limit(
    monkeypatch, usage_metadata, expected_error
):
    proposal = {"summary": "Correct the value.", "changes": []}
    responses = [
        {"totalTokens": 100},
        {
            "candidates": [
                {"content": {"parts": [{"text": json.dumps(proposal)}]}}
            ],
            "usageMetadata": usage_metadata,
        },
    ]

    def fake_request(request, timeout):
        return io.BytesIO(json.dumps(responses.pop(0)).encode("utf-8"))

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fake_request)

    result = call_gemini(
        "test-api-key",
        "Run tests",
        "failure",
        "source",
    )

    assert result.proposal is None
    assert expected_error in result.error
    assert result.usage["total_tokens"] == usage_metadata["totalTokenCount"]


def test_call_gemini_includes_retry_diagnostics_and_attempt_number(monkeypatch):
    proposal = {"summary": "Correct the value.", "changes": []}
    responses = [
        {"totalTokens": 200},
        {
            "candidates": [
                {"content": {"parts": [{"text": json.dumps(proposal)}]}}
            ],
            "usageMetadata": {
                "promptTokenCount": 200,
                "candidatesTokenCount": 20,
                "totalTokenCount": 220,
            },
        },
    ]
    requests = []

    def fake_request(request, timeout):
        requests.append(request)
        return io.BytesIO(json.dumps(responses.pop(0)).encode("utf-8"))

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fake_request)

    result = call_gemini(
        "test-api-key",
        "Run tests",
        "original failure",
        "source",
        attempt=2,
        retry_context="AssertionError: expected 2, received 1",
        prior_usage=[sample_usage(1, 100, 25, 125)],
    )

    prompt_body = json.loads(requests[1].data)
    prompt_text = prompt_body["contents"][0]["parts"][0]["text"]
    assert "Repair attempt: 2 of 3" in prompt_text
    assert "AssertionError: expected 2, received 1" in prompt_text
    assert result.usage["prompt_tokens"] == 200
    assert result.usage["output_tokens"] == 20
    assert result.usage["total_tokens"] == 220
    assert result.usage["repair_outcome"] == "proposal-returned"


def test_call_gemini_rejects_prompt_over_token_limit_before_generation(monkeypatch):
    requests = []

    def fake_request(request, timeout):
        requests.append(request)
        return io.BytesIO(
            json.dumps({"totalTokens": MAX_REPAIR_PROMPT_TOKENS + 1}).encode("utf-8")
        )

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fake_request)

    result = call_gemini("test-api-key", "Run tests", "failure", "source")

    assert len(requests) == 1
    assert requests[0].full_url.endswith(":countTokens")
    assert result.proposal is None
    assert "per-attempt token limit" in result.error
    assert result.usage["api_status"] == "budget-exhausted"


def test_call_gemini_stops_retry_when_prior_usage_is_unavailable(monkeypatch):
    def unexpected_request(*args, **kwargs):
        pytest.fail("A retry must not run when prior usage cannot be accounted for")

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", unexpected_request)

    with pytest.raises(RepairError, match="usage is unavailable"):
        call_gemini(
            "test-api-key",
            "Run tests",
            "failure",
            "source",
            attempt=2,
            retry_context="prior failure",
            prior_usage=[sample_usage(1)],
        )


def test_call_gemini_stops_when_next_attempt_would_exceed_total_budget(monkeypatch):
    requests = []
    prior_total = MAX_REPAIR_TOTAL_TOKENS - 2 - MAX_OUTPUT_TOKENS + 1

    def fake_request(request, timeout):
        requests.append(request)
        return io.BytesIO(json.dumps({"totalTokens": 2}).encode("utf-8"))

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fake_request)

    result = call_gemini(
        "test-api-key",
        "Run tests",
        "failure",
        "source",
        attempt=2,
        retry_context="prior failure",
        prior_usage=[sample_usage(1, 76_000, prior_total - 76_000, prior_total)],
    )

    assert len(requests) == 1
    assert result.proposal is None
    assert "budget is exhausted" in result.error
    assert result.usage["api_status"] == "budget-exhausted"
    assert requests[0].full_url.endswith(":countTokens")


def test_call_gemini_keeps_missing_usage_unavailable(monkeypatch):
    proposal = {"summary": "Correct the value.", "changes": []}
    responses = [
        {"totalTokens": 100},
        {"candidates": [{"content": {"parts": [{"text": json.dumps(proposal)}]}}]},
    ]

    def fake_request(request, timeout):
        return io.BytesIO(json.dumps(responses.pop(0)).encode("utf-8"))

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fake_request)

    result = call_gemini("test-api-key", "Run tests", "failure", "source")

    assert result.proposal is None
    assert "usage metadata is missing" in result.error
    assert result.usage["prompt_tokens"] is None
    assert result.usage["output_tokens"] is None
    assert result.usage["total_tokens"] is None
    assert result.usage["api_status"] == "success"
    assert result.usage["repair_outcome"] == "usage-metadata-missing"


def test_call_gemini_rejects_malformed_usage_metadata(monkeypatch):
    responses = [
        {"totalTokens": 100},
        {
            "candidates": [{"content": {"parts": [{"text": "{}"}]}}],
            "usageMetadata": {
                "promptTokenCount": 100,
                "candidatesTokenCount": "unknown",
                "totalTokenCount": 120,
            },
        },
    ]

    monkeypatch.setattr(
        "scripts.ai_repair.urllib.request.urlopen",
        lambda request, timeout: io.BytesIO(json.dumps(responses.pop(0)).encode("utf-8")),
    )

    result = call_gemini("test-api-key", "Run tests", "failure", "source")

    assert result.proposal is None
    assert "usage metadata is malformed" in result.error
    assert result.usage["repair_outcome"] == "usage-metadata-malformed"


def test_call_gemini_records_api_failure(monkeypatch):
    def fail_request(*args, **kwargs):
        raise OSError("network unavailable")

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fail_request)

    result = call_gemini("test-api-key", "Run tests", "failure", "source")

    assert result.proposal is None
    assert "network error or timeout" in result.error
    assert result.usage["api_status"] == "failed"
    assert result.usage["repair_outcome"] == "api-request-failed"
    assert result.usage["total_tokens"] is None


def test_repair_token_budget_is_configurable(monkeypatch):
    monkeypatch.setenv("GEMINI_REPAIR_TOKEN_BUDGET", "12345")
    assert get_repair_token_budget() == 12345

    monkeypatch.setenv("GEMINI_REPAIR_TOKEN_BUDGET", "not-a-number")
    with pytest.raises(RepairError, match="token budget is invalid"):
        get_repair_token_budget()


def test_demo_patch_uses_local_diagnostics_and_existing_artifact_validation(
    tmp_path, monkeypatch
):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = workspace / "target"
    create_git_repo(repo)
    base_sha = git(repo, "rev-parse", "HEAD")
    diagnostics = workspace / "diagnostics.txt"
    diagnostics.write_text(
        "FAILED test_greet_valid_name: expected Aayush, received AAYUSH",
        encoding="utf-8",
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-api-key")
    monkeypatch.chdir(workspace)

    def fake_call_gemini(*args, **kwargs):
        assert kwargs["attempt"] == 1
        return GeminiResult(
            {
                "summary": "Restore original name casing.",
                "changes": [{"path": "app/example.py", "content": "value = 'Aayush'\n"}],
            },
            sample_usage(1, 100, 25, 125),
        )

    monkeypatch.setattr("scripts.ai_repair.call_gemini", fake_call_gemini)

    monkeypatch.setattr(
        "sys.argv",
        [
            "ai_repair.py",
            "--repo",
            "target",
            "--demo-patch",
            "--diagnostics-file",
            "diagnostics.txt",
            "--source-sha",
            base_sha,
            "--base-sha",
            base_sha,
            "--failed-run-id",
            "123",
            "--output-dir",
            "demo-output",
        ],
    )

    assert repair_main() == 0
    manifest = strict_json_loads(
        (workspace / "demo-output" / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["attempt"] == 1
    assert manifest["failed_run_id"] == "123"
    assert manifest["source_sha"] == base_sha
    assert manifest["base_sha"] == base_sha
    assert manifest["usage_history"][0]["total_tokens"] == 125


def test_validate_usage_history_requires_sequential_attempts_and_actual_totals():
    history = [sample_usage(1, 100, 25, 125)]
    assert validate_usage_history(history, 1, require_complete=True) == 125

    with pytest.raises(RepairError, match="attempt sequence"):
        validate_usage_history([sample_usage(2, 100, 25, 125)], 1, require_complete=True)
    with pytest.raises(RepairError, match="usage is unavailable"):
        validate_usage_history([sample_usage(1)], 1, require_complete=True)


def test_call_gemini_fails_closed_on_detected_secrets(monkeypatch):
    def unexpected_request(*args, **kwargs):
        pytest.fail("Gemini must not receive secret-bearing diagnostic context")

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", unexpected_request)

    with pytest.raises(RepairError, match="secret-like material"):
        call_gemini(
            "test-api-key",
            "Run tests",
            "GITHUB_TOKEN=EXAMPLE_GITHUB_TOKEN_123456",
            "",
        )


def test_read_source_context_excludes_repair_tool_fixtures(tmp_path):
    repo = tmp_path / "repo"
    create_git_repo(repo)
    test_dir = repo / "tests"
    test_dir.mkdir()
    (test_dir / "test_ai_repair.py").write_text(
        'sample = "GITHUB_TOKEN=EXAMPLE_GITHUB_TOKEN_123456"\n',
        encoding="utf-8",
    )
    (test_dir / "test_app.py").write_text("def test_app():\n    assert True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "tests"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add diagnostic tests"],
        check=True,
        capture_output=True,
    )

    context = read_source_context(repo)

    assert "--- tests/test_app.py ---" in context
    assert "test_ai_repair.py" not in context
    assert "EXAMPLE_GITHUB_TOKEN" not in context


def test_validate_proposal_rejects_secret_bearing_summary():
    proposal = {
        "summary": "Use API_KEY=EXAMPLE_API_KEY_123456",
        "changes": [{"path": "app/example.py", "content": "value = 2\n"}],
    }

    with pytest.raises(RepairError, match="summary contains secret-like material"):
        validate_proposal(proposal)


def test_strict_json_rejects_duplicate_response_keys():
    with pytest.raises(ValueError, match="duplicate JSON key"):
        strict_json_loads('{"summary":"first","summary":"second"}')


def test_validate_proposal_rejects_test_file_changes():
    proposal = {
        "summary": "Change the test.",
        "changes": [{"path": "tests/test_app.py", "content": "assert True\n"}],
    }

    with pytest.raises(RepairError, match="outside the repair allowlist"):
        validate_proposal(proposal)


def test_validate_patch_text_rejects_path_traversal(tmp_path):
    repo = tmp_path / "repo"
    create_git_repo(repo)
    patch = (
        "diff --git a/../outside.py b/../outside.py\n"
        "--- a/../outside.py\n"
        "+++ b/../outside.py\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
    )

    with pytest.raises(RepairError, match="disallowed path"):
        validate_patch_text(repo, patch)


def test_validate_patch_text_rejects_file_creation(tmp_path):
    repo = tmp_path / "repo"
    create_git_repo(repo)
    patch = (
        "diff --git a/app/example.py b/app/example.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/app/example.py\n"
        "@@ -0,0 +1 @@\n"
        "+value = 2\n"
    )

    with pytest.raises(RepairError, match="file creation, deletion, or rename"):
        validate_patch_text(repo, patch)


def test_verify_diff_checks_staged_changes_and_rejects_untracked_files(tmp_path):
    repo = tmp_path / "repo"
    source_file = create_git_repo(repo)
    source_file.write_text("value = 2\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "app/example.py"],
        check=True,
    )

    verify_diff(repo, {"app/example.py"})

    (repo / "unexpected.txt").write_text("unexpected\n", encoding="utf-8")
    with pytest.raises(RepairError, match="Unexpected untracked file"):
        verify_diff(repo, {"app/example.py"})
