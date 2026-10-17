import { constants, openSync, fstatSync, readSync, closeSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";
/** Reads one bounded nonroot-owner private file. Callers clear returned bytes.
 * No-follow/nonblocking opens also refuse symlink and FIFO substitutions. */
export function readOwnerPrivateBytes(path: unknown, maximum: number): Buffer {
    const unavailable = () => new Error("PRIVATE_CONFIGURATION_UNAVAILABLE"), uid = process.getuid?.();
    if (typeof path !== "string" || !isAbsolute(path) || uid === undefined || uid === 0 || !Number.isSafeInteger(maximum) || maximum < 1 || maximum > 1048576)
        throw unavailable();
    let fd: number | undefined, bytes: Buffer | undefined, accepted = false;
    try {
        if (realpathSync(path) !== path)
            throw unavailable();
        const parent = statSync(dirname(path));
        if (!parent.isDirectory() || parent.uid !== uid || (parent.mode & 0o077) !== 0)
            throw unavailable();
        fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
        const before = fstatSync(fd);
        if (!before.isFile() || before.uid !== uid || before.nlink !== 1 || (before.mode & 0o077) !== 0 || before.size < 1 || before.size > maximum)
            throw unavailable();
        bytes = Buffer.alloc(maximum + 1);
        let size = 0;
        while (size < bytes.length) {
            const count = readSync(fd, bytes, size, bytes.length - size, null);
            if (count === 0)
                break;
            size += count;
        }
        const after = fstatSync(fd), current = statSync(path), currentParent = statSync(dirname(path));
        if (size !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs
            || after.mode !== before.mode || after.uid !== before.uid || after.gid !== before.gid || after.nlink !== 1
            || current.dev !== before.dev || current.ino !== before.ino || currentParent.dev !== parent.dev || currentParent.ino !== parent.ino
            || currentParent.uid !== uid || (currentParent.mode & 0o077) !== 0 || realpathSync(path) !== path)
            throw unavailable();
        accepted = true;
        return bytes.subarray(0, size);
    }
    catch {
        throw unavailable();
    }
    finally {
        if (fd !== undefined)
            closeSync(fd);
        if (!accepted)
            bytes?.fill(0);
    }
}
