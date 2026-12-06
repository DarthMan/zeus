#if defined _zeus_traceray_included
    #endinput
#endif
#define _zeus_traceray_included

#pragma reqlib zeus
#if !defined AMXMODX_NOAUTOLOAD
    #pragma loadlib zeus
#endif

/**
 * Global Constants
 */
#define ZEUS_INVALID_TRACE ZeusTrace: 0

/**
 * Ray Calculation Modes
 */
enum ZeusRayType
{
    RayType_EndPoint = 0, // vecEndOrDir is the exact world end position
    RayType_Infinite = 1, // vecEndOrDir is a direction vector cast to max trace distance
    RayType_Angles   = 2  // vecEndOrDir is Euler angles (Pitch, Yaw, Roll) cast to max trace distance
};

/**
 * Trace Filtering Scope
 */
enum ZeusTraceType
{
    TRACE_EVERYTHING    = 0, // Traces worldspawn, brush entities, solid entities, triggers, SOLID_NOT, and point entities
    TRACE_WORLD_ONLY    = 1, // Traces worldspawn BSP geometry only
    TRACE_ENTITIES_ONLY = 2, // Traces entities only (ignores worldspawn)
    TRACE_SOLIDS_ONLY   = 3  // Traces worldspawn and solid entities (automatically skips SOLID_NOT and SOLID_TRIGGER)
};

/**
 * 360-Degree Surface Orientation Modes
 */
enum ZeusSurfaceAngleMode
{
    SurfaceAngle_BrushEdge     = 0, // Aligns Up (+Z) to surface normal & Forward (+X) to hit BSP face's longest edge
    SurfaceAngle_TextureAxis   = 1, // Aligns Up (+Z) to surface normal & Forward (+X) to BSP face's texture S-axis
    SurfaceAngle_RayDir        = 2, // Aligns Up (+Z) to surface normal & Forward (+X) along trace ray direction
    SurfaceAngle_NormalForward = 3  // Aligns Forward (+X) straight out of surface normal (for wall-mounted models)
};

/**
 * Content Bitmasks
 */
#define ZEUS_CONTENTS_EMPTY         0x0
#define ZEUS_CONTENTS_SOLID         0x1
#define ZEUS_CONTENTS_WINDOW        0x2
#define ZEUS_CONTENTS_GRATE         0x8
#define ZEUS_CONTENTS_SLIME         0x10
#define ZEUS_CONTENTS_WATER         0x20
#define ZEUS_CONTENTS_LAVA          0x40
#define ZEUS_CONTENTS_SKY           0x400
#define ZEUS_CONTENTS_CURRENT_0     0x800
#define ZEUS_CONTENTS_CURRENT_90    0x1000
#define ZEUS_CONTENTS_CURRENT_180   0x2000
#define ZEUS_CONTENTS_CURRENT_270   0x4000
#define ZEUS_CONTENTS_CURRENT_UP    0x8000
#define ZEUS_CONTENTS_PLAYERCLIP    0x10000
#define ZEUS_CONTENTS_CURRENT_DOWN  0x20000
#define ZEUS_CONTENTS_MONSTER       0x2000000
#define ZEUS_CONTENTS_LADDER        0x20000000
#define ZEUS_CONTENTS_HITBOX        0x40000000

/**
 * Combined Trace Masks
 */
#define ZEUS_MASK_ALL               0xFFFFFFFF
#define ZEUS_MASK_SOLID             (ZEUS_CONTENTS_SOLID | ZEUS_CONTENTS_WINDOW | ZEUS_CONTENTS_GRATE | ZEUS_CONTENTS_MONSTER | ZEUS_CONTENTS_SKY)
#define ZEUS_MASK_PLAYERSOLID       (ZEUS_CONTENTS_SOLID | ZEUS_CONTENTS_WINDOW | ZEUS_CONTENTS_GRATE | ZEUS_CONTENTS_MONSTER | ZEUS_CONTENTS_PLAYERCLIP | ZEUS_CONTENTS_SKY)
#define ZEUS_MASK_SHOT              (ZEUS_CONTENTS_SOLID | ZEUS_CONTENTS_WINDOW | ZEUS_CONTENTS_GRATE | ZEUS_CONTENTS_MONSTER | ZEUS_CONTENTS_HITBOX | ZEUS_CONTENTS_SKY)
#define ZEUS_MASK_WATER             (ZEUS_CONTENTS_WATER | ZEUS_CONTENTS_SLIME | ZEUS_CONTENTS_LAVA)
#define ZEUS_MASK_OPAQUE            (ZEUS_CONTENTS_SOLID | ZEUS_CONTENTS_SKY)

/**
 * Executes a standalone BSP & entity ray trace without calling the engine's TraceLine.
 *
 * If a filter callback is provided, it must match the following signature:
 *   public bool: MyTraceFilter(const iEntity, const iContentsMask, const any: iData)
 * Return true to allow the ray to hit the entity, or false to ignore it.
 *
 * NOTE: The returned ZeusTrace handle MUST be freed using Zeus_CloseTrace() when finished.
 *
 * @param fVecStart     Starting world coordinates of the ray.
 * @param fVecEndOrDir  End coordinates, direction vector, or Euler angles depending on eRayType.
 * @param iFlags        Content bitmask flags (e.g., ZEUS_MASK_SOLID, ZEUS_MASK_SHOT, ZEUS_MASK_ALL).
 * @param eRayType      Method used to interpret fVecEndOrDir.
 * @param szFilter      Optional public callback name used to filter candidate entities.
 * @param iData         Optional arbitrary cell passed through to the filter callback.
 * @param eTraceType    Scope of geometry/entities to include in the trace.
 *
 * @return              A valid ZeusTrace handle, or ZEUS_INVALID_TRACE on failure.
 */
native ZeusTrace: Zeus_TraceRay(const Float: fVecStart[3], const Float: fVecEndOrDir[3], const iFlags, const ZeusRayType: eRayType = RayType_EndPoint, const szFilter[] = "", const any: iData = 0, const ZeusTraceType: eTraceType = TRACE_EVERYTHING);

/**
 * Sweeps an axis-aligned bounding box (hull) from fVecStart to fVecEnd against BSP hulls and entities.
 *
 * If a filter callback is provided, it must match the following signature:
 *   public bool: MyTraceFilter(const iEntity, const iContentsMask, const any: iData)
 * Return true to allow the hull to hit the entity, or false to ignore it.
 *
 * NOTE: The returned ZeusTrace handle MUST be freed using Zeus_CloseTrace() when finished.
 *
 * @param fVecStart     Starting world coordinates of the hull center.
 * @param fVecEnd       Target world coordinates of the hull center.
 * @param fVecMins      Local minimum bounding box extents relative to the hull origin.
 * @param fVecMaxs      Local maximum bounding box extents relative to the hull origin.
 * @param iFlags        Content bitmask flags (e.g., ZEUS_MASK_PLAYERSOLID, ZEUS_MASK_SOLID, ZEUS_MASK_ALL).
 * @param szFilter      Optional public callback name used to filter candidate entities.
 * @param iData         Optional arbitrary cell passed through to the filter callback.
 * @param eTraceType    Scope of geometry/entities to include in the trace.
 *
 * @return              A valid ZeusTrace handle, or ZEUS_INVALID_TRACE on failure.
 */
native ZeusTrace: Zeus_TraceHull(const Float: fVecStart[3], const Float: fVecEnd[3], const Float: fVecMins[3], const Float: fVecMaxs[3], const iFlags, const szFilter[] = "", const any: iData = 0, const ZeusTraceType: eTraceType = TRACE_EVERYTHING);

/**
 * Frees the memory allocated for a ZeusTrace handle and automatically resets
 * the passed handle variable to ZEUS_INVALID_TRACE (0).
 *
 * @param hTrace        The ZeusTrace handle variable to close and nullify.
 *
 * @return              True if the handle was valid and freed, false otherwise.
 */
native bool: Zeus_CloseTrace(&ZeusTrace: hTrace);

/**
 * Checks whether the trace ray impacted world geometry or an entity.
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              True if a hit occurred (flFraction < 1.0 or started in solid), false otherwise.
 */
native bool: Zeus_DidHit(const ZeusTrace: hTrace);

/**
 * Retrieves the fraction of the ray traveled before impact (0.0 to 1.0).
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              1.0 if nothing was hit, or a float between 0.0 and 1.0 representing the hit fraction.
 */
native Float: Zeus_GetTraceFraction(const ZeusTrace: hTrace);

/**
 * Retrieves the exact world coordinates where the trace stopped or impacted.
 *
 * @param hTrace        The ZeusTrace handle.
 * @param fVecEndPos    Output array [3] receiving the world end position.
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_GetTraceEndPosition(const ZeusTrace: hTrace, Float: fVecEndPos[3]);

/**
 * Retrieves the unit surface normal vector at the point of impact.
 *
 * @param hTrace        The ZeusTrace handle.
 * @param fVecNormal    Output array [3] receiving the surface normal vector.
 *
 * @return              1 on success, 0 on failure.
 */
native Zeus_GetTracePlaneNormal(const ZeusTrace: hTrace, Float: fVecNormal[3]);

/**
 * Computes the full 360-degree Euler angles (Pitch, Yaw, Roll) of the impacted surface,
 * supporting angled worldspawn geometry, static angled BSP brushes (such as func_breakable),
 * and dynamically rotated brush entities.
 *
 * @param hTrace        The ZeusTrace handle.
 * @param fVecAngles    Output array [3] receiving GoldSrc-ready Euler angles [0..360).
 * @param eMode         Alignment mode for the tangent axis (default: SurfaceAngle_BrushEdge).
 *
 * @return              True if surface angles were computed, false if the trace did not hit.
 */
native bool: Zeus_GetTraceSurfaceAngles(const ZeusTrace: hTrace, Float: fVecAngles[3], const ZeusSurfaceAngleMode: eMode = SurfaceAngle_BrushEdge);

/**
 * Retrieves the entity index impacted by the trace.
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              0 if worldspawn was hit, entity index (1..maxEntities) if an entity was hit, or -1 if no hit.
 */
native Zeus_GetTraceEntity(const ZeusTrace: hTrace);

/**
 * Checks whether the trace originated inside a solid volume.
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              True if the starting point was inside solid, false otherwise.
 */
native bool: Zeus_StartSolid(const ZeusTrace: hTrace);

/**
 * Checks whether the entire trace segment remained completely inside a solid volume.
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              True if the entire ray was inside solid, false otherwise.
 */
native bool: Zeus_AllSolid(const ZeusTrace: hTrace);

/**
 * Checks whether the trace passed through open air (ZEUS_CONTENTS_EMPTY).
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              True if open space was traversed, false otherwise.
 */
native bool: Zeus_InOpen(const ZeusTrace: hTrace);

/**
 * Checks whether the trace passed through a liquid volume (water, slime, or lava).
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              True if liquid was traversed, false otherwise.
 */
native bool: Zeus_InWater(const ZeusTrace: hTrace);

/**
 * Retrieves the converted content bitmask flags at the point of impact.
 *
 * @param hTrace        The ZeusTrace handle.
 *
 * @return              Content bitmask flags (e.g., ZEUS_CONTENTS_SOLID, ZEUS_CONTENTS_WATER, ZEUS_CONTENTS_SKY).
 */
native Zeus_GetTraceContents(const ZeusTrace: hTrace);

/**
 * Retrieves the BSP texture name of the surface impacted by the trace.
 *
 * @param hTrace        The ZeusTrace handle.
 * @param szTexture     Output buffer where the texture name will be copied.
 * @param iMaxLen       Maximum length of the output buffer.
 *
 * @return              Number of characters written to szTexture.
 */
native Zeus_GetTraceTexture(const ZeusTrace: hTrace, szTexture[], const iMaxLen);

/**
 * Example Usage:
 *
 * public bool: TraceFilter_IgnorePlayer(const iEntity, const iContentsMask, const any: iIgnoreEnt)
 * {
 *     return (iEntity != iIgnoreEnt);
 * }
 *
 * public TraceFromPlayer(const iPlayer)
 * {
 *     new Float: fVecStart[3];
 *     new Float: fVecAngles[3];
 *     Zeus_GetEntVar(iPlayer, "origin", fVecStart);
 *     Zeus_GetEntVar(iPlayer, "v_angle", fVecAngles);
 *
 *     new ZeusTrace: hTrace = Zeus_TraceRay(fVecStart, fVecAngles, ZEUS_MASK_SHOT, RayType_Angles, "TraceFilter_IgnorePlayer", iPlayer, TRACE_EVERYTHING);
 *     if (Zeus_DidHit(hTrace))
 *     {
 *         new Float: fVecHitPos[3];
 *         new Float: fVecSurfaceAngles[3];
 *         Zeus_GetTraceEndPosition(hTrace, fVecHitPos);
 *         Zeus_GetTraceSurfaceAngles(hTrace, fVecSurfaceAngles, SurfaceAngle_BrushEdge);
 *     }
 *
 *     // Frees memory and automatically sets hTrace = ZEUS_INVALID_TRACE
 *     Zeus_CloseTrace(hTrace);
 * }
 */