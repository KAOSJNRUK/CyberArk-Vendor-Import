using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Polly;
using Polly.Extensions.Http;

namespace CyberArk.Migrator.Infra;

public static class HttpSetup
{
    public static IServiceCollection AddHttpClients(this IServiceCollection services)
    {
        var retry = HttpPolicyExtensions
            .HandleTransientHttpError()
            .OrResult(r => r.StatusCode == HttpStatusCode.TooManyRequests)
            .WaitAndRetryAsync(5, i => TimeSpan.FromMilliseconds(200 * Math.Pow(2, i)));

        services.AddHttpClient("cyberark").AddPolicyHandler(retry);
        services.AddHttpClient("vendor").AddPolicyHandler(retry);
        return services;
    }
}