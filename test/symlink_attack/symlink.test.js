"use strict";

// Regression test for CVE-2026-76845 (symlink attack on extraction):
// sanitize() only checks that the textual extraction path stays under the
// target directory. If a component inside the target directory already exists
// on disk as a symlink (or a Windows junction) pointing elsewhere, mkdir()/open()
// follow it and an archive entry is written outside the target directory.
// Extraction must now refuse to write through such a pre-existing link.

const { expect } = require("chai");
const os = require("os");
const pth = require("path");
const fs = require("fs");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");

const IN_THE_WAY = /There is a file in the way/;

// Directory link: a junction on Windows (no special privilege needed there),
// a plain symlink elsewhere (the type argument is ignored outside Windows).
function linkDir(target, path) {
    fs.symlinkSync(pth.resolve(target), path, "junction");
}

// Build the archive in memory and reopen it, the way an untrusted upload arrives.
function makeZip(entries) {
    const zip = new Zip();
    entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? null : Buffer.from(e.content)));
    return new Zip(zip.toBuffer());
}

describe("ADM-ZIP - symlink inside the extraction target", () => {
    let base;
    let out;
    let outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        out = pth.join(base, "out");
        outside = pth.join(base, "outside");
        fs.mkdirSync(out);
        fs.mkdirSync(outside);
    });

    afterEach(() => {
        try {
            rimraf.sync(base);
        } catch (e) {
            // best effort cleanup of the temp directory
        }
    });

    it("extractAllTo refuses to write a file through a linked directory", () => {
        linkDir(outside, pth.join(out, "link"));
        const zip = makeZip([{ name: "link/pwned.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(out, true)).to.throw(IN_THE_WAY);
        expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
    });

    it("extractAllTo refuses to create a directory through a linked directory", () => {
        linkDir(outside, pth.join(out, "link"));
        const zip = makeZip([{ name: "link/sub/" }]);

        expect(() => zip.extractAllTo(out, true)).to.throw(IN_THE_WAY);
        expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
    });

    it("extractEntryTo refuses to write a file entry through a linked directory", () => {
        linkDir(outside, pth.join(out, "link"));
        const zip = makeZip([{ name: "link/pwned.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("link/pwned.txt", out, true, true)).to.throw(IN_THE_WAY);
        expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
    });

    it("extractEntryTo refuses to write a directory entry's children through a linked directory", () => {
        linkDir(outside, pth.join(out, "link"));
        const zip = makeZip([{ name: "link/" }, { name: "link/pwned.txt", content: "pwned" }]);

        expect(() => zip.extractEntryTo("link/", out, true, true)).to.throw(IN_THE_WAY);
        expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
    });

    it("extractAllToAsync refuses to write a file through a linked directory", () => {
        linkDir(outside, pth.join(out, "link"));
        const zip = makeZip([{ name: "link/pwned.txt", content: "pwned" }]);

        return zip.extractAllToAsync(out, true).then(
            () => {
                throw new Error("extraction through a symlink was expected to fail");
            },
            (err) => {
                expect(err.message).to.match(IN_THE_WAY);
                expect(fs.existsSync(pth.join(outside, "pwned.txt"))).to.equal(false);
            }
        );
    });

    it("extractAllToAsync refuses to create a directory through a linked directory", () => {
        linkDir(outside, pth.join(out, "link"));
        const zip = makeZip([{ name: "link/sub/" }]);

        return zip.extractAllToAsync(out, true).then(
            () => {
                throw new Error("extraction through a symlink was expected to fail");
            },
            (err) => {
                expect(err.message).to.match(/Unable to create folder/);
                expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
            }
        );
    });

    it("extractAllTo refuses to overwrite a file through a symlinked file", function () {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        try {
            // file symlinks need extra privileges on Windows
            fs.symlinkSync(victim, pth.join(out, "victim.txt"), "file");
        } catch (e) {
            this.skip();
        }
        const zip = makeZip([{ name: "victim.txt", content: "pwned" }]);

        expect(() => zip.extractAllTo(out, true)).to.throw(IN_THE_WAY);
        expect(fs.readFileSync(victim, "utf8")).to.equal("original");
    });

    it("still extracts into a target directory that is itself reached through a link", () => {
        const real = pth.join(base, "real");
        const rootLink = pth.join(base, "rootlink");
        fs.mkdirSync(real);
        linkDir(real, rootLink);
        const zip = makeZip([{ name: "dir/" }, { name: "dir/file.txt", content: "data" }]);

        zip.extractAllTo(rootLink, true);
        expect(fs.readFileSync(pth.join(real, "dir", "file.txt"), "utf8")).to.equal("data");
    });

    it("still extracts into a plain target directory", () => {
        const zip = makeZip([{ name: "a/" }, { name: "a/b/c.txt", content: "c" }, { name: "d.txt", content: "d" }]);

        zip.extractAllTo(out, true);
        expect(fs.readFileSync(pth.join(out, "a", "b", "c.txt"), "utf8")).to.equal("c");
        expect(fs.readFileSync(pth.join(out, "d.txt"), "utf8")).to.equal("d");
        zip.extractEntryTo("d.txt", out, false, true, false, "e.txt");
        expect(fs.readFileSync(pth.join(out, "e.txt"), "utf8")).to.equal("d");
    });
});
