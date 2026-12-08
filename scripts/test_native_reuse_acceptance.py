"""One-off real APT reuse proof; no release or catalog writes."""
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import archive_ubuntu as a


class NativeReuseAcceptance(unittest.TestCase):
    def test_two_real_perl_revisions(self):
        old = ("perl", "5.40.1-7ubuntu0.4")
        new = ("perl", "5.40.1-7ubuntu0.5")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "stage"
            stage.mkdir()
            for index in ("old-index", "new-index"):
                (root / index).mkdir()
            old_env = a.apt_environment(root / "old-index", "20261127T120000Z",
                                        "resolute-updates", "main")
            first = a.get_source(old, root / "first", old_env, a.MAX_ARCHIVE)
            new_env = a.apt_environment(root / "new-index", "",
                                        "resolute-updates", "main")
            second = a.source_files(new, new_env)
            shared = {n: (size, digest) for n, (size, digest) in second.items()
                      if first.get(n) == (size, digest)}
            self.assertTrue(shared)
            for name, (_, digest) in shared.items():
                shutil.copyfile(root / "first" / name, stage / f"sha256-{digest}")
            actual_run = a.subprocess.run
            log = []

            def capture(*args, **kwargs):
                if args[0][0] != "prlimit" or "source" not in args[0]:
                    return actual_run(*args, **kwargs)
                result = actual_run(*args, **kwargs, capture_output=True, text=True)
                log.append(result.stdout)
                print(result.stdout, flush=True)
                return result

            with patch.object(a.subprocess, "run", side_effect=capture):
                self.assertEqual(a.get_source(new, root / "second", new_env,
                                              a.MAX_ARCHIVE, staged=stage), second)
            for name in shared:
                self.assertIn(f"Skipping already downloaded file '{name}'", "\n".join(log))
            total = sum(size for size, _ in second.values())
            reused = sum(size for size, _ in shared.values())
            self.assertGreater(reused, 0)
            print("REAL_NATIVE_REUSE", "total", total, "skipped_bytes", reused,
                  "new_bytes", total - reused, flush=True)


if __name__ == "__main__":
    unittest.main()
