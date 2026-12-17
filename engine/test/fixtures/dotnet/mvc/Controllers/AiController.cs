using Anthropic.SDK;
using Anthropic.SDK.Messaging;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Shop.Web.Models;

namespace Shop.Web.Controllers;

[Route("api/[controller]/[action]")]
public class AiController(AnthropicClient claude) : Controller
{
    // weak: anyone can spend the AI budget
    [HttpPost] // @route
    public async Task<IActionResult> Ask([FromBody] AskRequest req)
    {
        var reply = await claude.Messages.GetClaudeMessageAsync(new MessageParameters { Messages = [new Message(RoleType.User, req.Text)] });
        return Ok(reply.Message.ToString());
    }

    // safe twin: signed in and rate limited
    [Authorize]
    [EnableRateLimiting("ai")]
    [HttpPost] // @route
    public async Task<IActionResult> AskMemberAsync([FromBody] AskRequest req)
    {
        var reply = await claude.Messages.GetClaudeMessageAsync(new MessageParameters { Messages = [new Message(RoleType.User, req.Text)] });
        return Ok(reply.Message.ToString());
    }
}
