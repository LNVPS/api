# Host clients

## Stopped VM disk moves

The exporter feeds the disk through `sparse::encode_sparse`, which reads in blocks and sends only non-zero runs as `D <offset> <length>` records followed by the bytes, then an `E <logical size> <data bytes>` trailer. Zero blocks are never sent.

Proxmox receiver: `truncate -s <logical size>` on the staging file, then one `dd oflag=seek_bytes conv=notrunc` per data record through the single ssh session. Zero ranges stay holes. The receiver checks the trailer, then hashes the staging file read back (a sparse file reads zeros fast), so the sha256 is the hash of the logical image and still equals the hash of the source. Chosen over `qemu-img convert -S` and `cp --sparse` because those need a seekable source, while this works on a pipe, and `dd`, `truncate`, `stat` and `sha256sum` are already on every PVE host, so no binary is added.

The zero detection block is the larger of the destination filesystem block (`stat -f -c %S` on the staging directory, read at run time) and the source sector size when the source reports one.

LibVirt has no `create_vm_from_disk` yet, so only its export side feeds this stream.
