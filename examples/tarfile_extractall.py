import sys
import tarfile
import tempfile
import zipfile


def unsafe_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp())
    tar.close()


def unsafe_member_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extract(tar.getmembers()[0], path=tempfile.mkdtemp())
    tar.close()


def managed_members_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), members=members_filter(tar))
    tar.close()


def filter_data_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), filter="data")
    tar.close()


def filter_data_member_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extract(tar.getmembers()[0], path=tempfile.mkdtemp(), filter="data")
    tar.close()


def custom_filter_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), filter=safe_member_filter)
    tar.close()


def filter_fully_trusted_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), filter="fully_trusted")
    tar.close()


def list_members_archive_handler(filename):
    tar = tarfile.open(filename)
    tar.extractall(path=tempfile.mkdtemp(), members=[])
    tar.close()


def provided_members_archive_handler(filename):
    tar = tarfile.open(filename)
    tarfile.extractall(path=tempfile.mkdtemp(), members=tar)
    tar.close()


def unrelated_zipfile_handler(filename):
    # a zipfile archive is not a tarfile; this extraction must not be
    # reported merely because this module also imports tarfile
    with zipfile.ZipFile(filename) as zf:
        zipfile.ZipFile.extractall(zf, path=tempfile.mkdtemp())


def safe_member_filter(member, path):
    if "../" in member.name:
        return None
    return member


def members_filter(tarfile):
    result = []
    for member in tarfile.getmembers():
        if '../' in member.name:
            print('Member name container directory traversal sequence')
            continue
        elif (member.issym() or member.islnk()) and ('../' in member.linkname):
            print('Symlink to external resource')
            continue
        result.append(member)
    return result


if __name__ == "__main__":
    if len(sys.argv) > 1:
        filename = sys.argv[1]
        unsafe_archive_handler(filename)
        unsafe_member_archive_handler(filename)
        managed_members_archive_handler(filename)
        filter_data_archive_handler(filename)
        filter_data_member_archive_handler(filename)
        custom_filter_archive_handler(filename)
        filter_fully_trusted_archive_handler(filename)
