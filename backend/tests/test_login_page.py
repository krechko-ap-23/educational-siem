import unittest

from app.ui import login_page


class LoginPageTest(unittest.TestCase):

    def test_login_form_and_security_policy(self):
        response = login_page()
        html = response.body.decode("utf-8")

        self.assertEqual(response.status_code, 200)

        self.assertIn('method="post"', html)
        self.assertIn('action="/ui/login"', html)
        self.assertIn('name="password"', html)
        self.assertIn('type="password"', html)
        self.assertIn('autocomplete="current-password"', html)
        self.assertIn('maxlength="256"', html)
        self.assertIn('/ui/static/css/style.css', html)

        self.assertNotIn('Неверный пароль.', html)
        self.assertIn(
            "style-src 'self'",
            response.headers["content-security-policy"],
        )

    def test_failed_login(self):
        response = login_page(failed=True)
        html = response.body.decode("utf-8")

        self.assertEqual(response.status_code, 401)
        self.assertIn("Неверный пароль.", html)
        self.assertIn('role="alert"', html)
        self.assertIn('aria-invalid="true"', html)
        self.assertIn('action="/ui/login"', html)


if __name__ == "__main__":
    unittest.main()
