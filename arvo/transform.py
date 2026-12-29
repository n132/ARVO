#This file is created to transform the url to some moved repo.
TRANS_TABLE = {
    '/src/freetype2': 'https://github.com/freetype/freetype2',
    '/src/freetype': "https://github.com/freetype/freetype",
    '/src/pcre2': "https://github.com/PCRE2Project/pcre2",
    '/src/skia/third_party/externals/libjpeg-turbo': 'https://github.com/libjpeg-turbo/libjpeg-turbo.git',
    '/src/radare2-regressions': 'https://github.com/rlaemmert/radare2-regressions.git',
    '/src/x264': 'https://code.videolan.org/videolan/x264.git',
    '/src/x265': 'https://bitbucket.org/multicoreware/x265_git.git',
    '/src/vorbis': 'https://gitlab.xiph.org/xiph/vorbis.git',
    '/src/theora': 'https://gitlab.xiph.org/xiph/theora.git',
    '/src/opus': 'https://gitlab.xiph.org/xiph/opus.git',
    '/src/ogg': 'https://gitlab.xiph.org/xiph/ogg.git',
    '/src/libxml2': 'https://gitlab.gnome.org/GNOME/libxml2.git',
    '/src/libmicrohttpd': 'https://git.gnunet.org/libmicrohttpd.git',
    '/src/wireshark': 'https://github.com/wireshark/wireshark.git',
    '/src/kimageformats': 'https://invent.kde.org/frameworks/kimageformats.git',
    '/src/extra-cmake-modules': 'https://github.com/KDE/extra-cmake-modules.git',
    '/src/kcodecs': 'https://github.com/KDE/kcodecs.git',
    '/src/karchive': 'https://github.com/KDE/karchive.git',
    '/src/qtbase': 'https://github.com/qt/qtbase.git',
    '/src/qttools': 'https://github.com/qt/qttools.git',
    '/src/libtheora': 'https://gitlab.xiph.org/xiph/theora.git',
    '/src/libva': "https://github.com/intel/libva.git",
    '/src/libssh2': "https://github.com/libssh2/libssh2.git",
    '/src/quickjs': "https://github.com/bellard/quickjs",
    '/src/lwan': "https://github.com/lpereira/lwan.git",
    '/src/graphicsmagick': "https://foss.heptapod.net/graphicsmagick/graphicsmagick",
    '/src/llvm': 'https://github.com/llvm/llvm-project.git',
    '/src/pcre': 'https://github.com/PhilipHazel/pcre2',
    '/src/gnulib': 'https://github.com/coreutils/gnulib.git',
    '/src/net-snmp': 'https://github.com/net-snmp/net-snmp.git',
    '/src/harfbuzz': 'https://github.com/harfbuzz/harfbuzz.git',
    '/src/matio': 'https://github.com/tbeu/matio.git',
    '/src/aspell': 'https://github.com/gnuaspell/aspell.git',
    '/src/libsndfile': "https://github.com/libsndfile/libsndfile.git",
    '/src/poppler': 'https://gitlab.freedesktop.org/poppler/poppler.git',
    '/src/gdal/poppler': 'https://gitlab.freedesktop.org/poppler/poppler.git',
    '/src/gdal/curl': 'https://github.com/curl/curl.git',
    '/src/cryptofuzz': 'https://github.com/MozillaSecurity/cryptofuzz.git',
    '/src/python-library-fuzzers': "https://github.com/hugovk/python-library-fuzzers.git",
    "/src/libreoffice": "https://git.libreoffice.org/core",
    "/src/libXfixes": "https://gitlab.freedesktop.org/xorg/lib/libxfixes.git",
    "/src/drm": "https://gitlab.freedesktop.org/mesa/libdrm.git",
    "/src/libXext": "https://gitlab.freedesktop.org/xorg/lib/libxext.git",
    "/src/fuzzing-headers": "https://github.com/JacobBarthelmeh/fuzzing-headers.git",
    "/src/wolf-ssl-ssh-fuzzers": "https://github.com/JacobBarthelmeh/wolf-ssl-ssh-fuzzers",
    '/src/ghostpdl': "https://github.com/ArtifexSoftware/ghostpdl.git",
    '/src/mupdf': "https://github.com/ArtifexSoftware/mupdf.git",
    '/src/jbig2dec': "https://github.com/ArtifexSoftware/jbig2dec.git",
    '/src/njs': "https://github.com/nginx/njs",
    '/src/nginx': "https://github.com/nginx/nginx",
}
# Only include non git project
TRANS_TYPE = {
    '/src/graphicsmagick': "hg"
}

# Order matters please don't change it if you are not sure the influence
globalStrReplace = {
    # mirrors.kernel.org resolves to IPv6 with no egress here and needs 7s to
    # connect over IPv4, so the fetch times out inside the container and the
    # image build fails. archive.ubuntu.com serves the same pool in about 1s.
    'https://mirrors.kernel.org/ubuntu/': 'http://archive.ubuntu.com/ubuntu/',
    'http://mirrors.kernel.org/ubuntu/': 'http://archive.ubuntu.com/ubuntu/',
    'https://mirrors.edge.kernel.org/ubuntu/': 'http://archive.ubuntu.com/ubuntu/',
    'http://mirrors.edge.kernel.org/ubuntu/': 'http://archive.ubuntu.com/ubuntu/',
    'https://www.tcpdump.org/release/libpcap-1.9.1.tar.gz': 'http://archive.ubuntu.com/ubuntu/pool/main/libp/libpcap/libpcap_1.9.1.orig.tar.gz',
    # nginx retired its Mercurial server: hg.nginx.org still answers but no
    # longer serves a repository, so the clone aborts and takes the build
    # with it.  Swap the whole command, as the pcre2 and x265 rules do.
    'hg clone http://hg.nginx.org/njs': 'git clone https://github.com/nginx/njs',
    'hg clone https://hg.nginx.org/njs': 'git clone https://github.com/nginx/njs',
    'hg clone http://hg.nginx.org/nginx/': 'git clone https://github.com/nginx/nginx',
    'hg clone http://hg.nginx.org/nginx': 'git clone https://github.com/nginx/nginx',
    'hg import $SRC/add_fuzzers.diff --no-commit':
        'git apply $SRC/add_fuzzers.diff || patch -p1 < $SRC/add_fuzzers.diff',
    'git clone --depth=1 https://bitbucket.org/jwzawadzki/wireshark-fuzzdb.git':
        'mkdir -p $SRC/wireshark-fuzzdb/samples'
        ' && touch $SRC/wireshark-fuzzdb/samples/placeholder',
    # python3-distutils was dropped in Ubuntu 24.04 (distutils left the stdlib
    # in Python 3.12), so apt has no candidate and the install step fails.
    # setuptools carries the distutils that gpsd's scons build looks for.
    'scons python3-distutils': 'scons python3-setuptools',
    # zlibc left Debian after buster and is in neither focal nor noble, so
    # apt has no candidate and the whole install step fails.  Nothing links
    # against it: it was a transparent-decompression preload, not a build
    # dependency.  Drop it and keep the rest of the line intact.
    'autoconf zlibc libtool': 'autoconf libtool',
    # kimageformats clones its 18 dependencies from inside prepare_build.sh,
    # where neither TRANS_TABLE nor this table can see them.  invent.kde.org
    # and code.qt.io both drop large fetches here -- a 321s timeout on
    # extra-cmake-modules, a mid-pack 'early EOF' on qtbase -- and the
    # script runs under bash -eu, so one bad fetch ends the image build.
    # Point the clones at the GitHub mirrors, which carry the same commits
    # (each recorded rev was checked against them), matching what the two
    # tables above now say for the same repos.
    "RUN $SRC/kimageformats/autotests/ossfuzz/prepare_build.sh":
        "RUN sed -i"
        " -e 's#https://invent.kde.org/frameworks/#https://github.com/KDE/#g'"
        # code[.]qt[.]io, not code.qt.io: the literal spelling is itself a
        # key in this table, so it would rewrite this sed script and leave
        # a no-op behind.  [.] matches the same character to sed.
        " -e 's#git://code[.]qt[.]io/qt/#https://github.com/qt/#g'"
        " $SRC/kimageformats/autotests/ossfuzz/prepare_build.sh"
        " && $SRC/kimageformats/autotests/ossfuzz/prepare_build.sh",
    # noble moved apt's sources to deb822 in sources.list.d/ubuntu.sources
    # and left /etc/apt/sources.list a comment stub, so the project's own
    # uncomment-deb-src sed matches nothing and `apt-get build-dep` dies
    # with "You must put some 'deb-src' URIs".  Flip Types: deb as well,
    # guarded so it stays a no-op on focal, where that file is absent.
    r"sed -i -e '/^#\s*deb-src.*\smain\s\+restricted/s/^#//' /etc/apt/sources.list":
        r"sed -i -e '/^#\s*deb-src.*\smain\s\+restricted/s/^#//' /etc/apt/sources.list ; sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true",
    'git://anongit.freedesktop.org/xorg/lib/libXext': 'https://gitlab.freedesktop.org/xorg/lib/libxext.git',
    'git://anongit.freedesktop.org/mesa/drm': 'https://gitlab.freedesktop.org/mesa/libdrm.git',
    'git://anongit.freedesktop.org/git/xorg/lib/libXfixes': 'https://gitlab.freedesktop.org/xorg/lib/libxfixes.git',
    'https://bitbucket.org/multicoreware/x265_git/src/stable/': 'https://bitbucket.org/multicoreware/x265_git.git',
    'http://download.icu-project.org/files/icu4c/59.1/icu4c-59_1-src.tgz': 'https://github.com/unicode-org/icu/releases/download/release-59-1/icu4c-59_1-src.tgz',
    'git://git.gnome.org/libxml2': "https://gitlab.gnome.org/GNOME/libxml2.git",
    'svn co svn://vcs.exim.org/pcre2/code/trunk pcre2': 'git clone https://github.com/PCRE2Project/pcre2 pcre2',
    'https://git.savannah.nongnu.org/r/freetype/freetype2':'https://github.com/freetype/freetype2',
    'https://git.savannah.gnu.org/git/freetype/freetype2.git': "https://github.com/freetype/freetype2",
    'https://git.sv.nongnu.org/r/freetype/freetype2.git': "https://github.com/freetype/freetype2",
    'git://git.sv.nongnu.org/freetype/freetype2.git': "https://github.com/freetype/freetype2",
    'https://gitlab.freedesktop.org/freetype/freetype.git': 'https://github.com/freetype/freetype',
    'ftp://ftp.unidata.ucar.edu/pub/netcdf/netcdf-4.4.1.1.tar.gz':'http://ppmcore.mpi-cbg.de/upload/netcdf-4.4.1.1.tar.gz',
    'https://github.com/01org/libva':'https://github.com/intel/libva.git',
    'https://github.com/intel/libva\n':'https://github.com/intel/libva.git\n',
    'http://www.zlib.net/zlib-1.2.11.tar.gz':'https://www.zlib.net/fossils/zlib-1.2.11.tar.gz',
    'https://jannau.net/dav1d_fuzzer_seed_corpus.zip':'https://download.videolan.org/pub/videolan/testing/contrib/dav1d/dav1d_fuzzer_seed_corpus.zip',
    'git://git.xiph.org/ogg.git': 'https://gitlab.xiph.org/xiph/ogg.git',
    'https://github.com/xiph/ogg.git': 'https://gitlab.xiph.org/xiph/ogg.git',
    'git://git.xiph.org/opus.git':'https://gitlab.xiph.org/xiph/opus.git',
    'git://git.xiph.org/theora.git':'https://gitlab.xiph.org/xiph/theora.git',
    'git://git.xiph.org/vorbis.git':'https://gitlab.xiph.org/xiph/vorbis.git',
    'svn co http://svn.xiph.org/trunk/ogg':"git clone https://gitlab.xiph.org/xiph/ogg.git",
    'git://git.videolan.org/git/x264.git':'https://code.videolan.org/videolan/x264.git',
    'http://lcamtuf.coredump.cx/afl/demo/afl_testcases.tgz':'https://lcamtuf.coredump.cx/afl/demo/afl_testcases.tgz',
    'https://downloads.apache.org/maven/maven-3/3.6.3/binaries/apache-maven-3.6.3-bin.zip':'https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.6.3/apache-maven-3.6.3-bin.zip',
    "https://downloads.apache.org/maven/maven-3/3.8.6/binaries/apache-maven-3.8.6-bin.zip": "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.8.6/apache-maven-3.8.6-bin.zip",
    "https://downloads.apache.org/maven/maven-3/3.8.5/binaries/apache-maven-3.8.5-bin.zip": "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.8.5/apache-maven-3.8.5-bin.zip",
    'https://dlcdn.apache.org/maven/maven-3/3.8.6/binaries/apache-maven-3.8.6-bin.zip':'https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.8.6/apache-maven-3.8.6-bin.zip',
    "https://dlcdn.apache.org/maven/maven-3/3.8.5/binaries/apache-maven-3.8.5-bin.zip":'https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.8.5/apache-maven-3.8.5-bin.zip',
    "https://opus-codec.org/static/testvectors/opus_testvectors.tar.gz":"http://opus-codec.org/static/testvectors/opus_testvectors.tar.gz",
    "https://anongit.freedesktop.org/git/harfbuzz.git": "https://github.com/harfbuzz/harfbuzz.git",
    "git://anongit.kde.org/extra-cmake-modules":"https://github.com/KDE/extra-cmake-modules.git",
    'git://anongit.kde.org/kimageformats':'https://invent.kde.org/frameworks/kimageformats.git',
    "git://anongit.kde.org/karchive":"https://github.com/KDE/karchive.git",
    "https://invent.kde.org/frameworks/extra-cmake-modules": "https://github.com/KDE/extra-cmake-modules",
    "https://invent.kde.org/frameworks/karchive": "https://github.com/KDE/karchive",
    "git://code.qt.io/qt/": "https://github.com/qt/",
    "git://git.savannah.gnu.org/gnulib.git":"https://github.com/coreutils/gnulib.git",
    'svn co http://llvm.org/svn/llvm-project/llvm/trunk':"git clone https://github.com/llvm/llvm-project.git",
    'svn co svn://vcs.exim.org/pcre/code/trunk':'git clone https://github.com/PhilipHazel/pcre2',
    'https://github.com/cmeister2/libssh2.git':'https://github.com/libssh2/libssh2.git',
    'git://git.code.sf.net/p/matio/matio': 'https://github.com/tbeu/matio.git',
    'https://github.com/cmeister2/aspell.git':'https://github.com/gnuaspell/aspell.git',
    'https://github.com/erikd/libsndfile.git':"https://github.com/libsndfile/libsndfile.git",
    "https://anongit.freedesktop.org/git/poppler/poppler.git":'https://gitlab.freedesktop.org/poppler/poppler.git',
    "https://gitlab.freedesktop.org/ceyhunalp/poppler.git":'https://gitlab.freedesktop.org/poppler/poppler.git',
    "https://github.com/guidovranken/cryptofuzz\n": "https://github.com/MozillaSecurity/cryptofuzz.git\n",
    "git://anongit.freedesktop.org/libreoffice/core": "https://git.libreoffice.org/core",
    "https://gnunet.org/git": "https://git.gnunet.org",
    'curl http://': "curl -L http://",
    'curl https://': "curl -L https://",
    'curl ftp://': "curl -L ftp://",
    '&& curl http': "&& curl -L http",
    '&& curl ftp': "&& curl -L ftp",
    " --depth 1":"",
    " --depth=1":"",
    " --depth ":" --jobs ",
    " --recursive ": " ",
    "autoconf_2.72-3_all.deb": "autoconf_2.72-3ubuntu1_all.deb",
    "https://github.com/guidovranken/fuzzing-headers.git": "https://github.com/JacobBarthelmeh/fuzzing-headers.git",
    "https://github.com/guidovranken/fuzzing-headers": "https://github.com/JacobBarthelmeh/fuzzing-headers",
    "https://github.com/guidovranken/wolf-ssl-ssh-fuzzers": "https://github.com/JacobBarthelmeh/wolf-ssl-ssh-fuzzers",
    "git://git.ghostscript.com/ghostpdl": "https://github.com/ArtifexSoftware/ghostpdl",
    "http://git.ghostscript.com/ghostpdl": "https://github.com/ArtifexSoftware/ghostpdl",
    "https://git.ghostscript.com/ghostpdl": "https://github.com/ArtifexSoftware/ghostpdl",
    "git://git.ghostscript.com/mupdf": "https://github.com/ArtifexSoftware/mupdf",
    "http://git.ghostscript.com/mupdf": "https://github.com/ArtifexSoftware/mupdf",
    "https://git.ghostscript.com/mupdf": "https://github.com/ArtifexSoftware/mupdf",
    "git://git.ghostscript.com/jbig2dec": "https://github.com/ArtifexSoftware/jbig2dec",
    "http://git.ghostscript.com/jbig2dec": "https://github.com/ArtifexSoftware/jbig2dec",
    "https://git.ghostscript.com/jbig2dec": "https://github.com/ArtifexSoftware/jbig2dec",
}
# The las 
pname_table = {
    'libpng-proto':"libprotobuf-mutator", # Only one issue...
    'pcapplusplus':"PcapPlusPlus",
    'skia-ftz':'skia',
}
removed_repo = [
    '/src/cryptofuzz-corpora', "/src/flac-fuzzers",
    '/src/wireshark-fuzzdb',
]
def check_trans_table(item_name,item_url,item_type):
    if item_name in removed_repo:
        return None,None,None
    if item_name in TRANS_TABLE:
        if item_name in TRANS_TYPE:
            type = TRANS_TYPE[item_name]
        else:
            type = 'git'
        return item_name, TRANS_TABLE[item_name],type
    else:
        return item_name, item_url,item_type

if __name__ == "__main__":
    pass
