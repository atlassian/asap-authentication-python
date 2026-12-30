import os
from unittest import IsolatedAsyncioTestCase as TestCase
from unittest import mock
from unittest.mock import AsyncMock as CoroutineMock
from unittest.mock import Mock

import aiohttp
from multidict import CIMultiDict

from atlassian_jwt_auth.contrib.aiohttp import HTTPSPublicKeyRetriever
from atlassian_jwt_auth.key import PEM_FILE_TYPE
from atlassian_jwt_auth.tests import utils
from atlassian_jwt_auth.tests.test_public_key_provider import (
    get_expected_and_os_proxies_dict,
)


class DummyHTTPSPublicKeyRetriever(HTTPSPublicKeyRetriever):
    def set_headers(self, headers):
        self._session.get.return_value.headers.update(headers)

    def set_text(self, text):
        self._session.get.return_value.text.return_value = text

    def _get_session(self) -> Mock:
        session = Mock(spec=aiohttp.ClientSession)
        session.attach_mock(CoroutineMock(), "get")

        resp = session.get.return_value
        resp.headers = CIMultiDict({"content-type": PEM_FILE_TYPE})
        resp.text = CoroutineMock(return_value="i-am-a-public-key")
        resp.raise_for_status = Mock(name="raise_for_status")
        return session


class BaseHTTPSPublicKeyRetrieverTestMixin:
    """Tests for aiohttp.HTTPSPublicKeyRetriever class for RS256 algorithm"""

    def setUp(self):
        self._private_key_pem = self.get_new_private_key_in_pem_format()
        self._public_key_pem = utils.get_public_key_pem_for_private_key_pem(
            self._private_key_pem
        )
        self.base_url = "https://example.com"

    async def test_retrieve(self):
        """Check if retrieve method returns public key"""
        retriever = DummyHTTPSPublicKeyRetriever(self.base_url)
        retriever.set_text(self._public_key_pem)
        self.assertEqual(await retriever.retrieve("example/eg"), self._public_key_pem)

    async def test_retrieve_with_charset_in_content_type_h(self):
        """Check if retrieve method correctly checks content-type"""
        headers = {"content-type": "application/x-pem-file;charset=UTF-8"}
        retriever = DummyHTTPSPublicKeyRetriever(self.base_url)
        retriever.set_text(self._public_key_pem)
        retriever.set_headers(headers)

        self.assertEqual(await retriever.retrieve("example/eg"), self._public_key_pem)

    async def test_retrieve_fails_with_different_content_type(self):
        """
        Check if retrieve method raises an error for incorrect content-type
        """
        headers = {"content-type": "different/not-supported"}
        retriever = DummyHTTPSPublicKeyRetriever(self.base_url)
        retriever.set_text(self._public_key_pem)
        retriever.set_headers(headers)

        with self.assertRaises(ValueError):
            await retriever.retrieve("example/eg")

    async def test_retrieve_session_uses_env_proxy(self):
        """tests that the underlying session makes use of environmental
        proxy configured.
        """
        proxy_location = "https://example.proxy"
        key_id = "example/eg"
        expected_proxies, proxy_dict = get_expected_and_os_proxies_dict(proxy_location)
        with mock.patch.dict(os.environ, proxy_dict, clear=True):
            retriever = DummyHTTPSPublicKeyRetriever(self.base_url)
            self.assertEqual(retriever._proxies, expected_proxies)
            await retriever.retrieve(key_id)
            retriever._session.get.assert_called_once_with(
                f"{self.base_url}/{key_id}",
                headers={"accept": PEM_FILE_TYPE},
                proxy=expected_proxies[self.base_url.split(":")[0]],
            )


class HTTPSPublicKeyRetrieverSessionTest(TestCase):
    """Tests for the shared aiohttp session lifecycle."""

    def setUp(self):
        # Ensure a clean class-level session before each test.
        HTTPSPublicKeyRetriever._class_session = None

    def tearDown(self):
        HTTPSPublicKeyRetriever._class_session = None

    def test_get_session_creates_session_on_first_call(self):
        """_get_session creates a new ClientSession when none is cached."""
        new_session = Mock(spec=aiohttp.ClientSession)
        type(new_session).closed = mock.PropertyMock(return_value=False)

        with mock.patch("aiohttp.ClientSession", return_value=new_session):
            # Call the unbound method directly to avoid __init__ side-effects.
            result = HTTPSPublicKeyRetriever._get_session(object.__new__(HTTPSPublicKeyRetriever))

        self.assertIs(result, new_session)
        self.assertIs(HTTPSPublicKeyRetriever._class_session, new_session)

    def test_get_session_reuses_open_session(self):
        """_get_session returns the cached session when it is still open."""
        open_session = Mock(spec=aiohttp.ClientSession)
        type(open_session).closed = mock.PropertyMock(return_value=False)
        HTTPSPublicKeyRetriever._class_session = open_session

        with mock.patch("aiohttp.ClientSession") as mock_cls:
            result = HTTPSPublicKeyRetriever._get_session(object.__new__(HTTPSPublicKeyRetriever))
            mock_cls.assert_not_called()

        self.assertIs(result, open_session)

    def test_get_session_recreates_closed_session(self):
        """Regression test for issue #143: a closed class session is replaced.

        When pytest-asyncio (or any framework) tears down and recreates the
        event loop between tests, the previously cached ClientSession becomes
        unusable.  _get_session must detect the closed session and create a
        fresh one so that subsequent calls succeed.
        """
        closed_session = Mock(spec=aiohttp.ClientSession)
        type(closed_session).closed = mock.PropertyMock(return_value=True)
        HTTPSPublicKeyRetriever._class_session = closed_session

        new_session = Mock(spec=aiohttp.ClientSession)
        type(new_session).closed = mock.PropertyMock(return_value=False)

        with mock.patch("aiohttp.ClientSession", return_value=new_session):
            result = HTTPSPublicKeyRetriever._get_session(object.__new__(HTTPSPublicKeyRetriever))

        self.assertIs(result, new_session)
        self.assertIsNot(result, closed_session)
        self.assertIs(HTTPSPublicKeyRetriever._class_session, new_session)


class RS256HTTPSPublicKeyRetrieverTest(
    utils.RS256KeyTestMixin, BaseHTTPSPublicKeyRetrieverTestMixin, TestCase
):
    """Tests for aiohttp.HTTPSPublicKeyRetriever class for RS256 algorithm"""


class ES256HTTPSPublicKeyRetrieverTest(
    utils.RS256KeyTestMixin, BaseHTTPSPublicKeyRetrieverTestMixin, TestCase
):
    """Tests for aiohttp.HTTPSPublicKeyRetriever class for ES256 algorithm"""
