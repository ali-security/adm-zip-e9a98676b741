"use strict";

// Regression test for GHSA-p634-w6r4-rjp2:
// A ZIP archive may declare two entries with the same name. adm-zip kept both in
// its entry list (used by getEntries()/extractAllTo()) but only the last one in
// its name table (used by getEntry()/readFile()), so one name resolved to two
// different contents. An application validating an entry through getEntry()
// before calling extractAllTo() could approve one file while different bytes
// were written to disk under that name. Such archives must now be rejected.

const { expect } = require("chai");
const os = require("os");
const pth = require("path");
const fs = require("fs");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

// Build a valid two-entry archive ("a.txt" = FIRST, "b.txt" = SECOND) and then
// rename the first entry to "b.txt" in both its local and central directory
// headers. The names have the same length, so every offset stays valid.
function craftDuplicateZip() {
    const zip = new Zip({ noSort: true });
    zip.addFile("a.txt", Buffer.from("FIRST"));
    zip.addFile("b.txt", Buffer.from("SECOND"));
    const buf = Buffer.from(zip.toBuffer());

    const from = Buffer.from("a.txt");
    const to = Buffer.from("b.txt");
    let replaced = 0;
    for (let i = buf.indexOf(from); i !== -1; i = buf.indexOf(from, i + from.length)) {
        to.copy(buf, i);
        replaced++;
    }
    // local file header + central directory header of the first entry
    expect(replaced).to.equal(2);
    return buf;
}

describe("ADM-ZIP - duplicate entry names - GHSA-p634-w6r4-rjp2", () => {
    const target = pth.join(os.tmpdir(), "adm-zip-ghsa-p634-w6r4-rjp2-" + process.pid + "-" + Date.now());

    afterEach(() => rimraf.sync(target));

    it("reads an archive with distinct entry names", () => {
        const zip = new Zip({ noSort: true });
        zip.addFile("a.txt", Buffer.from("FIRST"));
        zip.addFile("b.txt", Buffer.from("SECOND"));
        const reopened = new Zip(zip.toBuffer(), { noSort: true });

        expect(reopened.getEntries().map((e) => e.entryName)).to.deep.equal(["a.txt", "b.txt"]);
        expect(reopened.getEntry("b.txt").getData().toString()).to.equal("SECOND");
        expect(reopened.readAsText("a.txt")).to.equal("FIRST");
    });

    it("getEntry() rejects a duplicated name instead of returning the last duplicate", () => {
        const zip = new Zip(craftDuplicateZip(), { noSort: true });
        expect(() => zip.getEntry("b.txt")).to.throw(/Duplicate entry name/);
    });

    it("readFile() rejects a duplicated name", () => {
        const zip = new Zip(craftDuplicateZip(), { noSort: true });
        expect(() => zip.readFile("b.txt")).to.throw(/Duplicate entry name/);
    });

    it("getEntries() rejects an archive with a duplicated name", () => {
        const zip = new Zip(craftDuplicateZip(), { noSort: true });
        expect(() => zip.getEntries()).to.throw(/Duplicate entry name/);
    });

    it("rejects the archive at load time when entries are read eagerly", () => {
        expect(() => new Zip(craftDuplicateZip(), { noSort: true, readEntries: true })).to.throw(/Duplicate entry name/);
    });

    it("extractAllTo() rejects the archive before writing any file", () => {
        const zip = new Zip(craftDuplicateZip(), { noSort: true });
        expect(() => zip.extractAllTo(target, false)).to.throw(/Duplicate entry name/);
        expect(fs.existsSync(pth.join(target, "b.txt"))).to.equal(false);
    });

    it("extractAllToAsync() rejects the archive before writing any file", async () => {
        const zip = new Zip(craftDuplicateZip(), { noSort: true });
        let error = null;
        try {
            await zip.extractAllToAsync(target, false, false);
        } catch (e) {
            error = e;
        }
        expect(error).to.be.an("error");
        expect(error.message).to.match(/Duplicate entry name/);
        expect(fs.existsSync(pth.join(target, "b.txt"))).to.equal(false);
    });

    it("does not report names that are Object.prototype keys as duplicates", () => {
        const zip = new Zip();
        zip.addFile("constructor", Buffer.from("C"));
        zip.addFile("toString", Buffer.from("T"));
        zip.addFile("hasOwnProperty", Buffer.from("H"));
        const reopened = new Zip(zip.toBuffer());

        expect(
            reopened
                .getEntries()
                .map((e) => e.entryName)
                .sort()
        ).to.deep.equal(["constructor", "hasOwnProperty", "toString"]);
        expect(reopened.readAsText("toString")).to.equal("T");
    });
});
