import io
import itertools
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from porter.tools.ota_downloader import OtaDownloader, ProbeResult, SecureSession
import requests
from urllib3.response import HTTPResponse
from urllib3.exceptions import ProtocolError


def response(status=200, data=b'abc', headers=None):
    r = requests.Response()
    r.status_code = status
    r.url = 'https://example.com/rom.zip'
    r.headers.update(headers or {})
    r.raw = HTTPResponse(body=io.BytesIO(data), preload_content=False)
    return r


class DownloaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dl = OtaDownloader(output_dir=self.tmp.name, retries=0)
        self.addCleanup(self.dl.session.close)
        self.path = Path(self.tmp.name) / 'rom.zip'
        self.probe = ProbeResult('https://example.com/rom.zip', '', 'rom.zip', 3)
        self.dl.resolve_url = Mock(return_value=self.probe)

    def download(self, reply, **kwargs):
        with patch.object(self.dl.session, 'get', return_value=reply):
            return self.dl.download(self.probe.url, **kwargs)

    def test_download(self):
        self.assertTrue(self.download(response(headers={'Content-Length': '3'})))
        self.assertEqual(self.path.read_bytes(), b'abc')

    def test_resume(self):
        self.path.write_bytes(b'a')
        self.assertTrue(self.download(response(206, b'bc', {'Content-Range': 'bytes 1-2/3', 'Content-Length': '2'})))
        self.assertEqual(self.path.read_bytes(), b'abc')

    def test_ignored_range_restarts(self):
        self.path.write_bytes(b'a')
        self.assertTrue(self.download(response(headers={'Content-Length': '3'})))
        self.assertEqual(self.path.read_bytes(), b'abc')

    def test_bad_range_rejected(self):
        self.path.write_bytes(b'a')
        self.assertFalse(self.download(response(206, b'bc', {'Content-Range': 'bytes 0-1/3'})))
        self.assertEqual(self.path.read_bytes(), b'a')

    def test_416_is_failure(self):
        self.path.write_bytes(b'a')
        self.assertFalse(self.download(response(416)))

    def test_oversized_local_file_restarts(self):
        self.path.write_bytes(b'wrong data')
        self.assertTrue(self.download(response(headers={'Content-Length': '3'})))
        self.assertEqual(self.path.read_bytes(), b'abc')

    def test_short_body_fails(self):
        self.assertFalse(self.download(response(data=b'a', headers={'Content-Length': '3'})))

    def test_md5_mismatch_fails(self):
        self.probe.md5 = '0' * 32
        self.assertFalse(self.download(response(headers={'Content-Length': '3'})))

    def test_no_resume_retry(self):
        self.dl.retries = 1

        def attempt(probe, path, offset, resume):
            self.assertEqual(offset, 0)
            if not Path(path).exists():
                Path(path).write_bytes(b'a')
                raise requests.ConnectionError('interrupted')
            Path(path).write_bytes(b'abc')
            return True

        with patch.object(self.dl, '_do_download_attempt', side_effect=attempt):
            self.assertTrue(self.dl.download(self.probe.url, resume=False))

    def test_metadata_uses_ranges(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('META-INF/com/android/metadata', 'post-build-version=16\npost-sdk-level=36\n')
            z.writestr('payload.bin', b'x' * (5 * 1024 * 1024))
        data = buf.getvalue()
        self.probe.size = len(data)

        def get_range(url, start, end):
            self.assertLessEqual(end - start + 1, 4 * 1024 * 1024)
            return data[start:end + 1]

        with patch.object(self.dl, '_range_get', side_effect=get_range):
            self.assertEqual(self.dl.fetch_metadata(self.probe.url)['android_version'], '16')

    def test_range_ignored_is_rejected(self):
        with patch.object(self.dl.session, 'get', return_value=response()):
            with self.assertRaises(ValueError):
                self.dl._range_get(self.probe.url, 1, 2)

    def test_unsafe_filename(self):
        dl = OtaDownloader(output_dir=self.tmp.name)
        self.addCleanup(dl.session.close)
        with patch.object(dl.session, 'head', return_value=response()), patch.object(dl.session, 'get', side_effect=lambda *a, **kw: response()):
            for name in ('../escape', '/tmp/escape', '..', 'a\\b'):
                with self.assertRaises(ValueError):
                    dl.resolve_url(self.probe.url, custom_name=name)

    def test_redirect_downgrade_rejected(self):
        r = response(302, headers={'Location': 'http://example.com/rom.zip'})
        with self.assertRaises(ValueError):
            SecureSession().get_redirect_target(r)

    def test_parallel_ranges(self, encoding=None, interrupt=False):
        data = b'abcdefghijk'
        self.probe.size = len(data)
        seen = []

        def get(url, headers, **kwargs):
            start, end = map(int, headers['Range'].removeprefix('bytes=').split('-'))
            seen.append((start, end))
            headers = {'Content-Range': f'bytes {start}-{end}/{len(data)}'}
            if encoding is not None:
                headers['Content-Encoding'] = encoding
            reply = response(206, data[start:end + 1], headers)
            if interrupt and start == 0 and end > 0 and seen.count((start, end)) == 1:
                def broken_stream(*args, **kwargs):
                    yield data[start:start + 1]
                    raise ProtocolError('connection interrupted')
                reply.raw.stream = broken_stream
            return reply

        session = Mock()
        session.__enter__ = Mock(return_value=session)
        session.__exit__ = Mock(return_value=False)
        session.get = get
        with patch.object(self.dl.session, 'get', side_effect=get), patch.object(self.dl, '_build_session', return_value=session):
            self.assertTrue(self.dl._parallel_download(self.probe, str(self.path)))
        self.assertEqual(self.path.read_bytes(), data)
        self.assertEqual(len(seen), 6 if interrupt else 5)
        self.assertFalse(Path(str(self.path) + '.part').exists())

    def test_parallel_cdn_charset_is_not_content_compression(self):
        for encoding in ('UTF-8', 'utf8', ' identity ', ''):
            with self.subTest(encoding=encoding):
                self.test_parallel_ranges(encoding)

    def test_parallel_real_compression_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Encoded range'):
            self.test_parallel_ranges('gzip')

    def test_parallel_stream_disconnect_retries_only_segment(self):
        self.dl.retries = 1
        self.test_parallel_ranges(interrupt=True)

    def test_parallel_segment_size_is_bounded(self):
        self.dl.connections = 1
        with patch('porter.tools.ota_downloader.PARALLEL_SEGMENT', 3):
            self.test_parallel_ranges()

    def test_slow_segment_times_out_and_removes_partial_file(self):
        self.dl.connections = 1
        with patch('porter.tools.ota_downloader.time.monotonic', side_effect=itertools.count(0, 301)):
            with self.assertRaises(requests.Timeout):
                self.test_parallel_ranges()
        self.assertFalse(Path(str(self.path) + '.part').exists())

    def test_parallel_no_range_falls_back(self):
        with patch.object(self.dl.session, 'get', return_value=response()):
            self.assertFalse(self.dl._parallel_download(self.probe, str(self.path)))
        self.assertFalse(self.path.exists())

    def test_parallel_bad_range_preserves_destination(self):
        self.path.write_bytes(b'original')
        capability = response(206, b'a', {'Content-Range': 'bytes 0-0/3'})
        session = Mock()
        session.__enter__ = Mock(return_value=session)
        session.__exit__ = Mock(return_value=False)
        session.get.side_effect = lambda *a, **k: response(206, b'bad', {'Content-Range': 'bytes 0-2/999'})
        with patch.object(self.dl.session, 'get', return_value=capability), patch.object(self.dl, '_build_session', return_value=session):
            with self.assertRaises(ValueError):
                self.dl._parallel_download(self.probe, str(self.path))
        self.assertEqual(self.path.read_bytes(), b'original')
        self.assertFalse(Path(str(self.path) + '.part').exists())

    def test_works_without_tqdm_installed(self):
        import builtins
        import hashlib
        import importlib

        real_import = builtins.__import__

        def block_tqdm(name, *args, **kwargs):
            if name == 'tqdm' or name.startswith('tqdm.'):
                raise ModuleNotFoundError("No module named 'tqdm'")
            return real_import(name, *args, **kwargs)

        saved_tqdm = {k: v for k, v in sys.modules.items() if k == 'tqdm' or k.startswith('tqdm.')}
        saved_mod = sys.modules.get('porter.tools.ota_downloader')
        try:
            for k in list(saved_tqdm):
                sys.modules.pop(k, None)
            sys.modules.pop('porter.tools.ota_downloader', None)
            with patch.object(builtins, '__import__', side_effect=block_tqdm):
                mod = importlib.import_module('porter.tools.ota_downloader')
            dl = mod.OtaDownloader(output_dir=self.tmp.name, retries=0)
            self.addCleanup(dl.session.close)
            probe = mod.ProbeResult('https://example.com/rom.zip', '', 'rom.zip', 3, md5=hashlib.md5(b'abc').hexdigest())
            dl.resolve_url = Mock(return_value=probe)
            with patch.object(dl.session, 'get', return_value=response(headers={'Content-Length': '3'})):
                self.assertTrue(dl.download(probe.url))
            self.assertEqual(self.path.read_bytes(), b'abc')
        finally:
            sys.modules.update(saved_tqdm)
            if saved_mod is not None:
                sys.modules['porter.tools.ota_downloader'] = saved_mod


if __name__ == '__main__':
    unittest.main()
