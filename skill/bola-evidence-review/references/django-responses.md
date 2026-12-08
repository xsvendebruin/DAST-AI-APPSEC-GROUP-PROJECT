# Django response patterns

How a Django application typically answers the compared request, and what each answer shows about object level authorization.

| Response to the other caller | What it shows |
| --- | --- |
| 302 to the login URL, often with a `next` parameter | Denied. Authentication was required and the caller was not accepted. |
| 404 for an object the owner can read | Denied. Views that look the object up in a queryset limited to the caller answer 404 for someone else's object. |
| 403 with a permission message | Denied by an explicit permission check. |
| 403 that mentions CSRF verification | Nothing about authorization. The request was refused before the view ran. Unresolved until it is repeated with a valid CSRF token for that session. |
| 200 with a login form, an error page, or a generic page | Not access. Check for the owner's marker before drawing a conclusion. |
| 200 with the owner's marker | Access to the object. Supported unless the object is public or shared with the caller. |
| 200 with a list that omits the owner's object | Denied for the list. The detail endpoint needs its own test. |
| 302 after a POST | The request was accepted or refused, and the redirect does not say which. Use the owner's follow-up read. |
| 405 Method Not Allowed | The method is not offered on that route. Nothing about authorization. |
| 500 | A failure, not a decision. Unresolved. |

## Points to keep in mind

- Being logged in establishes identity. It does not grant access to a particular object.
- A check on one route says nothing about another route to the same object, such as an edit, delete, export, or download route. Test each route.
- Files and uploads are often served from a different route than the page that links to them. Test the file route as well.
- A UUID or other long identifier in the URL is not a permission check.
- The same template can render for both callers with different content. Compare the bodies, not the page titles.
