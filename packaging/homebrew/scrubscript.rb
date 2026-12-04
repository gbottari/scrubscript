# The formula for the Homebrew tap. One `brew install` brings scrubscript and the two
# programs it runs: gitleaks, which finds the secrets, and age, which encrypts the backups.
# The url and sha256 name a tagged release; tests/brew-test.sh installs it from a local
# tarball instead.
class Scrubscript < Formula
  include Language::Python::Shebang

  desc "Keep secrets out of Claude Code transcripts"
  homepage "https://github.com/gbottari/scrubscript"
  url "https://github.com/gbottari/scrubscript/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "731f9c6d57dfa12703b28c7786a300e4e7059bed452e4943f9d3a24a908af019"
  license "MIT"

  depends_on "age"
  depends_on "gitleaks"
  depends_on "python@3.13"

  def install
    libexec.install "scrubscript.py"
    rewrite_shebang detected_python_shebang, libexec/"scrubscript.py"
    bin.install_symlink libexec/"scrubscript.py" => "scrubscript"
  end

  test do
    assert_match "scrubscript #{version}", shell_output("#{bin}/scrubscript --version")

    # A session with a fake token in it: the read-only audit must find it, which
    # takes the gitleaks this formula depends on.
    # Joined from two pieces so this file holds no credential-shaped literal.
    token = ["ghp_", "R4nD0mT0k3nB0dyZ7xQ2mN6pL5vK3wJ8cYtH"].join
    (testpath/"config/projects/-tmp-app/0b5c3f1e-2c3d-4e5f-8a9b-0c1d2e3f4a5b.jsonl").write <<~JSON
      {"type":"user","message":{"role":"user","content":"GITHUB_TOKEN=#{token}"}}
    JSON
    ENV["CLAUDE_CONFIG_DIR"] = (testpath/"config").to_s
    ENV["XDG_CONFIG_HOME"] = (testpath/"xdg-config").to_s
    ENV["XDG_STATE_HOME"] = (testpath/"xdg-state").to_s
    output = shell_output("#{bin}/scrubscript --all")
    assert_match "found 1 secret", output
    refute_match token, output

    # The backups encrypt with age, which must be the one this formula brought.
    assert_match(/\d+\.\d+/, shell_output("#{formula_opt_bin("age")}/age --version"))
    assert_predicate formula_opt_bin("age")/"age-keygen", :executable?
  end
end
