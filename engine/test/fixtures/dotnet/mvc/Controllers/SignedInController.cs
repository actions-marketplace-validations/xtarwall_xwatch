using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Web.Controllers;

/// <summary>Every API controller deriving from this needs a signed-in user.</summary>
[ApiController]
[Authorize]
[Route("api/[controller]")]
public abstract class SignedInController : ControllerBase
{
}
