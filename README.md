`pdbcrust`:
===============================
`pdbcrust` is a c-library wrapper around the rust [pdb crate](https://github.com/willglynn/pdb). The API only exports a minimum subset of the pdb crate functionality.

The project is used by MemProcFS to provide pdb debug symbol support on Linux.



License:
===================

Licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.



Changelog:
===================
[v1.0](https://github.com/ufrisk/pdbcrust/releases/tag/v1.0)
* Initial release

[v1.1](https://github.com/ufrisk/pdbcrust/releases/tag/v1.1)
* Add fallback to leading-underscore for undecorated names.
