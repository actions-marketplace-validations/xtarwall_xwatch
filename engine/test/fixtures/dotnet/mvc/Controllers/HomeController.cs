using Microsoft.AspNetCore.Mvc;

namespace Shop.Web.Controllers;

public class HomeController : Controller
{
    public IActionResult Index() => View(); // @route  conventional route: not followed

    [NonAction]
    public void Helper() { }
}
