import hashlib
import json
import subprocess

import pytest

from scripts.ai_repair import (
    CANDIDATE_COMMIT_MESSAGE,
    GIT_TIMEOUT_SECONDS,
    RepairError,
    apply_patch_file,
    call_gemini,
    create_candidate_commit,
    generate_patch,
    git,
    main as repair_main,
    redact_secrets,
    read_exact_text,
    read_source_context,
    strict_json_loads,
    validate_patch_manifest,
    validate_patch_text,
    validate_proposal,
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
                "failed_run_id": "123",
                "patch_sha256": hashlib.sha256(patch.encode("utf-8")).hexdigest(),
                "schema_version": 1,
                "source_sha": "a" * 40,
                "summary_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
            }
        ),
        encoding="utf-8",
    )

    validate_patch_manifest(manifest_path, patch, summary, "a" * 40, "123")

    with pytest.raises(RepairError, match="different failed source"):
        validate_patch_manifest(manifest_path, patch, summary, "b" * 40, "123")
    with pytest.raises(RepairError, match="different failed workflow run"):
        validate_patch_manifest(manifest_path, patch, summary, "a" * 40, "456")
    with pytest.raises(RepairError, match="digest"):
        validate_patch_manifest(
            manifest_path,
            patch + "tampered",
            summary,
            "a" * 40,
            "123",
        )
    with pytest.raises(RepairError, match="summary does not match"):
        validate_patch_manifest(
            manifest_path,
            patch,
            "A different summary.",
            "a" * 40,
            "123",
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

    assert generate_patch(repo, output_dir, proposal, "123", source_sha)

    patch = read_exact_text(output_dir / "repair.patch")
    manifest_path = output_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    summary = read_exact_text(output_dir / "summary.txt")
    assert manifest["source_sha"] == source_sha
    assert manifest["failed_run_id"] == "123"
    assert manifest["patch_sha256"] == hashlib.sha256(patch.encode("utf-8")).hexdigest()
    assert manifest["summary_sha256"] == hashlib.sha256(summary.encode("utf-8")).hexdigest()
    validate_patch_manifest(manifest_path, patch, summary, source_sha, "123")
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
    generate_patch(repo, output_dir, proposal, "123", source_sha)

    changed_paths = apply_patch_file(
        repo,
        output_dir / "repair.patch",
        output_dir / "summary.txt",
        output_dir / "manifest.json",
        source_sha,
        "123",
    )

    assert changed_paths == {"app/example.py"}
    assert source_file.read_text(encoding="utf-8") == "value = 2\n"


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
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_path))
    monkeypatch.setattr(
        "scripts.ai_repair.sys.argv",
        [
            "ai_repair.py",
            "--repo",
            str(repo),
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


def test_call_gemini_reports_network_errors(monkeypatch):
    def fail_request(*args, **kwargs):
        raise OSError("network unavailable")

    monkeypatch.setattr("scripts.ai_repair.urllib.request.urlopen", fail_request)

    with pytest.raises(RepairError, match="network error or timeout"):
        call_gemini("test-api-key", "Run tests", "", "")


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
