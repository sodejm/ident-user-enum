# ident-user-enum
ident-user-enum is a simple PERL script to query the ident service (113/TCP) in order to determine the owner of the process listening on each TCP port of a target system.

## Software bill of materials

[`repository.cdx.json`](repository.cdx.json) is a CycloneDX 1.6 inventory of the
Perl interpreter and the modules directly declared in `ident-user-enum.pl`,
including the core pragmas `strict` and `warnings`. The repository does not pin
the interpreter or module versions. The inventory is marked incomplete because
it cannot identify installed versions, transitive modules, or system packages.

After changing `ident-user-enum.pl` or `INSTALL`, regenerate the inventory and
commit it with the change. The following commands use only Python 3.11 or later
and its standard library. They read the inputs without running the Perl script.

```sh
python3 tools/repository_sbom.py
python3 tools/repository_sbom.py --check
python3 -B -m unittest discover -s tests
```

The generator recognizes single-line `use Module;` and `require Module;`
declarations. Update the generator and its tests when adding another Perl source
file, a CPAN manifest, or a different loading syntax.
